package snapshotfs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/wow220809/evproof/pkg/ir"
)

const (
	DefaultMaxFileBytes      int64 = 1 << 20  // 1 MiB per file
	DefaultMaxTotalBytes     int64 = 16 << 20 // 16 MiB total per SnapshotFS session
	DefaultMaxFiles          int   = 256
	DefaultMaxGlobMatches    int   = 256
	maxRandomAccessFileBytes int64 = 16 << 30 // 16 GiB cap for read-only random-access binary stores (e.g. etcd snap/db)
	maxSymlinkHops           int   = 8        // bounded chroot-safe symlink traversal depth
	maxStatHashBytes         int64 = 64 << 20 // 64 MiB cap for streaming SHA-256 in Stat
)

// DirEntry describes a single entry in a virtual directory.
type DirEntry struct {
	Name       string
	IsDir      bool
	Size       int64
	IsSymlink  bool
	LinkTarget string
}

// FileStat describes metadata of a single virtual path without following a leaf symlink
// (while also reporting chroot-safe resolution details when Type == "symlink").
type FileStat struct {
	Exists         bool
	Path           string
	Type           string // "file", "dir", "symlink", "other", or "" when !Exists
	Size           int64
	Mode           string
	ModTimeRFC3339 string
	LinkTarget     string
	ResolvedPath   string
	ResolvedType   string
	ResolvedSize   int64
	SHA256         string
	ResolveError   string
}

// PathResolverFS is an optional extension to SnapshotFS that resolves in-root symlinks
// to their canonical virtual path (used to enforce sensitive-path checks across symlinks).
type PathResolverFS interface {
	ResolvePath(virtualPath string) (resolvedVirtualPath string, err error)
}

// StatFS is an optional extension to SnapshotFS that reports lstat + chroot-safe symlink
// resolution metadata without opening or hashing target file contents.
type StatFS interface {
	Stat(virtualPath string) (FileStat, error)
}

// SnapshotFS is the minimal, read-only, root-confined virtual filesystem interface
// shared by all deterministic Evaluators and generic read-only exploration primitives.
type SnapshotFS interface {
	RootID() string
	Plane() ir.Plane
	ReadFile(virtualPath string) (data []byte, sha256Hex string, err error)
	ListDir(virtualPath string) ([]DirEntry, error)
	Glob(virtualPattern string) ([]string, error)
}

// ReaderAtFS is an optional extension to SnapshotFS for deterministic binary evaluators
// that must perform bounded random-access page reads (e.g. multi-GiB offline BoltDB
// snapshots) without loading the entire file into memory.
type ReaderAtFS interface {
	OpenReadOnlyAt(virtualPath string) (r io.ReaderAt, size int64, closer io.Closer, err error)
}

// Limits configures per-session resource quotas on DirFS.
type Limits struct {
	MaxFileBytes   int64
	MaxTotalBytes  int64
	MaxFiles       int
	MaxGlobMatches int
}

// DirFS implements SnapshotFS backed by a local read-only directory tree.
// It resolves rootDir once at construction and confines every path walk and
// symlink resolution strictly beneath rootDir (chroot semantics), preventing
// traversal or symlink escape to the host filesystem.
type DirFS struct {
	rootReal string
	rootID   string
	plane    ir.Plane
	limits   Limits

	mu        sync.Mutex
	usedBytes int64
	usedFiles int
}

// NewDirFS creates a strictly root-confined SnapshotFS rooted at rootDir.
// Only offline artifact planes (host_persisted, container_merged, or their sub-planes) are permitted.
func NewDirFS(rootDir, rootID string, plane ir.Plane, limits Limits) (*DirFS, error) {
	if err := ir.ValidatePlane(plane); err != nil {
		return nil, err
	}
	if !ir.PlaneMatches(plane, ir.PlaneHostPersisted) && !ir.PlaneMatches(plane, ir.PlaneContainerMerged) {
		return nil, fmt.Errorf("fail-closed: SnapshotFS only permits offline artifact planes (host_persisted/container_merged), got %q", plane)
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve rootDir: %w", err)
	}
	// Resolve symlinks on rootDir itself (e.g. macOS /var -> /private/var) ONCE;
	// every path component beneath rootReal is checked with os.Lstat (no symlinks allowed).
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("eval symlinks on rootDir: %w", err)
	}
	info, err := os.Stat(realRoot)
	if err != nil {
		return nil, fmt.Errorf("stat rootDir: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("rootDir %q is not a directory", rootDir)
	}

	if limits.MaxFileBytes <= 0 {
		limits.MaxFileBytes = DefaultMaxFileBytes
	}
	if limits.MaxTotalBytes <= 0 {
		limits.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if limits.MaxFiles <= 0 {
		limits.MaxFiles = DefaultMaxFiles
	}
	if limits.MaxGlobMatches <= 0 {
		limits.MaxGlobMatches = DefaultMaxGlobMatches
	}
	if strings.TrimSpace(rootID) == "" {
		rootID = filepath.Base(realRoot)
	}

	return &DirFS{
		rootReal: realRoot,
		rootID:   rootID,
		plane:    plane,
		limits:   limits,
	}, nil
}

func (d *DirFS) RootID() string  { return d.rootID }
func (d *DirFS) Plane() ir.Plane { return d.plane }

// splitVirtualPath validates virtualPath BEFORE any path cleaning: rejects empty,
// NUL bytes, backslashes, and ".." traversal segments.
func splitVirtualPath(virtualPath string) ([]string, string, error) {
	if virtualPath == "" {
		return nil, "", fmt.Errorf("empty virtual path")
	}
	if strings.ContainsRune(virtualPath, '\x00') || strings.ContainsRune(virtualPath, '\\') {
		return nil, "", fmt.Errorf("invalid character in virtual path %q", virtualPath)
	}
	if len(virtualPath) > 4096 {
		return nil, "", fmt.Errorf("virtual path exceeds 4096 bytes")
	}
	rawParts := strings.Split(virtualPath, "/")
	parts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return nil, "", fmt.Errorf("path traversal segment '..' refused in %q", virtualPath)
		}
		parts = append(parts, seg)
	}
	clean := "/" + strings.Join(parts, "/")
	return parts, clean, nil
}

// ValidateVirtualPath validates a virtual SnapshotFS path before any path cleaning,
// rejecting empty/whitespace-only strings, NUL bytes, backslashes, ".." traversal
// segments, and paths exceeding 4096 bytes. Returns the canonical leading-slash path.
func ValidateVirtualPath(virtualPath string) (string, error) {
	if strings.TrimSpace(virtualPath) == "" {
		return "", fmt.Errorf("empty virtual path")
	}
	_, clean, err := splitVirtualPath(virtualPath)
	if err != nil {
		return "", err
	}
	return clean, nil
}

// sanitizePathErr replaces any host filesystem path inside OS errors with the
// corresponding virtual path while preserving os.ErrNotExist / os.ErrPermission.
func (d *DirFS) sanitizePathErr(err error, virtualPath string) error {
	if err == nil {
		return nil
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		return &os.PathError{
			Op:   pe.Op,
			Path: virtualPath,
			Err:  pe.Err,
		}
	}
	if d.rootReal != "" && strings.Contains(err.Error(), d.rootReal) {
		return fmt.Errorf("%s", strings.ReplaceAll(err.Error(), d.rootReal, "<snapshot-root>"))
	}
	return err
}

// resolveConfined walks virtualPath beneath d.rootReal using os.Lstat with chroot-safe
// in-root symlink resolution: guest-absolute symlinks re-anchor to d.rootReal, relative
// symlinks are resolved against the current virtual directory, ".." underflow above "/"
// fails closed, hop count is capped at maxSymlinkHops, and dangling/masked symlinks
// return a distinct non-os.ErrNotExist error so callers never confuse them with absent files.
func (d *DirFS) resolveConfined(virtualPath string) (hostPath string, resolvedVirtual string, lstatInfo os.FileInfo, err error) {
	parts, cleanPath, err := splitVirtualPath(virtualPath)
	if err != nil {
		return "", "", nil, err
	}
	if len(parts) == 0 {
		info, err := os.Lstat(d.rootReal)
		if err != nil {
			return "", "", nil, d.sanitizePathErr(err, "/")
		}
		return d.rootReal, "/", info, nil
	}

	curParts := make([]string, 0, len(parts))
	queue := make([]string, len(parts))
	copy(queue, parts)
	hops := 0
	// symRemain tracks how many leading segments in queue came from a symlink target
	// expansion. Missing segments with symRemain > 0 are genuine dangling symlinks
	// (distinct non-os.ErrNotExist error); missing caller segments beneath a valid
	// intermediate symlink (e.g. usrmerge /lib -> usr/lib) preserve os.ErrNotExist.
	symRemain := 0

	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]
		fromSymlink := symRemain > 0
		if symRemain > 0 {
			symRemain--
		}

		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(curParts) == 0 {
				return "", "", nil, fmt.Errorf("symlink target escapes snapshot root at %q", cleanPath)
			}
			curParts = curParts[:len(curParts)-1]
			continue
		}

		nextParts := append(append([]string(nil), curParts...), seg)
		hostStep := d.joinRoot(nextParts)
		info, lerr := os.Lstat(hostStep)
		if lerr != nil {
			if fromSymlink && os.IsNotExist(lerr) {
				// Distinct non-os.ErrNotExist error so callers (e.g. k8snode masked systemd
				// units -> /dev/null) fail closed instead of falling through.
				return "", "", nil, fmt.Errorf("dangling symlink at %q: target does not exist inside snapshot root", cleanPath)
			}
			return "", "", nil, d.sanitizePathErr(lerr, cleanPath)
		}

		if info.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxSymlinkHops {
				return "", "", nil, fmt.Errorf("symlink depth limit (%d) exceeded at %q", maxSymlinkHops, cleanPath)
			}
			target, rerr := os.Readlink(hostStep)
			if rerr != nil {
				return "", "", nil, d.sanitizePathErr(rerr, cleanPath)
			}
			if target == "" || len(target) > 4096 || strings.ContainsRune(target, '\x00') || strings.ContainsRune(target, '\\') {
				return "", "", nil, fmt.Errorf("invalid symlink target at %q", cleanPath)
			}
			tParts := strings.Split(target, "/")
			if strings.HasPrefix(target, "/") {
				curParts = nil
			}
			newQueue := make([]string, 0, len(tParts)+len(queue))
			newQueue = append(newQueue, tParts...)
			newQueue = append(newQueue, queue...)
			queue = newQueue
			symRemain += len(tParts)
			continue
		}

		if len(queue) > 0 && !info.IsDir() {
			return "", "", nil, fmt.Errorf("non-directory intermediate component at %q", cleanPath)
		}
		curParts = nextParts
		lstatInfo = info
	}

	hostPath = d.joinRoot(curParts)
	if len(curParts) == 0 {
		info, err := os.Lstat(d.rootReal)
		if err != nil {
			return "", "", nil, d.sanitizePathErr(err, cleanPath)
		}
		lstatInfo = info
		resolvedVirtual = "/"
	} else {
		resolvedVirtual = "/" + strings.Join(curParts, "/")
	}

	// Defense-in-depth containment check.
	if hostPath != d.rootReal && !strings.HasPrefix(hostPath, d.rootReal+string(filepath.Separator)) {
		return "", "", nil, fmt.Errorf("resolved path escapes snapshot root at %q", cleanPath)
	}
	return hostPath, resolvedVirtual, lstatInfo, nil
}

func (d *DirFS) joinRoot(parts []string) string {
	if len(parts) == 0 {
		return d.rootReal
	}
	all := make([]string, 0, len(parts)+1)
	all = append(all, d.rootReal)
	all = append(all, parts...)
	return filepath.Join(all...)
}

func (d *DirFS) sanitizeLinkTarget(target string) string {
	if d.rootReal != "" && strings.Contains(target, d.rootReal) {
		return strings.ReplaceAll(target, d.rootReal, "<snapshot-root>")
	}
	return target
}

// ResolvePath resolves in-root symlinks for virtualPath and returns the canonical virtual path.
func (d *DirFS) ResolvePath(virtualPath string) (string, error) {
	_, resolved, _, err := d.resolveConfined(virtualPath)
	return resolved, err
}

// Stat returns lstat metadata for virtualPath (without following a leaf symlink), plus
// chroot-safe resolution details for symlinks. File hashing is handled by ObserveStat.
func (d *DirFS) Stat(virtualPath string) (FileStat, error) {
	parts, cleanPath, err := splitVirtualPath(virtualPath)
	if err != nil {
		return FileStat{}, err
	}

	var hostPath string
	var linfo os.FileInfo
	if len(parts) == 0 {
		hostPath = d.rootReal
		linfo, err = os.Lstat(hostPath)
		if err != nil {
			return FileStat{}, d.sanitizePathErr(err, "/")
		}
	} else {
		parentVirtual := "/"
		if len(parts) > 1 {
			parentVirtual = "/" + strings.Join(parts[:len(parts)-1], "/")
		}
		parentHost, _, parentInfo, perr := d.resolveConfined(parentVirtual)
		if perr != nil {
			if os.IsNotExist(perr) {
				return FileStat{Exists: false, Path: cleanPath}, nil
			}
			return FileStat{}, perr
		}
		if !parentInfo.IsDir() {
			return FileStat{Exists: false, Path: cleanPath}, nil
		}
		hostPath = filepath.Join(parentHost, parts[len(parts)-1])
		linfo, err = os.Lstat(hostPath)
		if err != nil {
			if os.IsNotExist(err) {
				return FileStat{Exists: false, Path: cleanPath}, nil
			}
			return FileStat{}, d.sanitizePathErr(err, cleanPath)
		}
	}

	st := FileStat{
		Exists:         true,
		Path:           cleanPath,
		Size:           linfo.Size(),
		Mode:           linfo.Mode().String(),
		ModTimeRFC3339: linfo.ModTime().UTC().Format("2006-01-02T15:04:05Z"),
	}

	switch {
	case linfo.Mode()&os.ModeSymlink != 0:
		st.Type = "symlink"
		if rawTarget, rerr := os.Readlink(hostPath); rerr == nil {
			st.LinkTarget = d.sanitizeLinkTarget(rawTarget)
		}
		_, resolvedVirt, resolvedInfo, rerr := d.resolveConfined(cleanPath)
		if rerr != nil {
			st.ResolveError = rerr.Error()
		} else {
			st.ResolvedPath = resolvedVirt
			switch {
			case resolvedInfo.IsDir():
				st.ResolvedType = "dir"
			case resolvedInfo.Mode().IsRegular():
				st.ResolvedType = "file"
				st.ResolvedSize = resolvedInfo.Size()
			default:
				st.ResolvedType = "other"
			}
		}
	case linfo.IsDir():
		st.Type = "dir"
	case linfo.Mode().IsRegular():
		st.Type = "file"
	default:
		st.Type = "other"
	}

	return st, nil
}

// ReadFile reads a bounded regular file confined to rootDir, verifies SameFile to close
// TOCTOU races, updates session budgets, and returns the raw bytes + lowercase SHA-256 hex.
func (d *DirFS) ReadFile(virtualPath string) ([]byte, string, error) {
	hostPath, _, lstatInfo, err := d.resolveConfined(virtualPath)
	if err != nil {
		return nil, "", err
	}
	if !lstatInfo.Mode().IsRegular() {
		return nil, "", fmt.Errorf("only regular files readable: %q", virtualPath)
	}

	d.mu.Lock()
	if d.usedFiles >= d.limits.MaxFiles {
		d.mu.Unlock()
		return nil, "", fmt.Errorf("file read budget exceeded (%d files)", d.limits.MaxFiles)
	}
	remainingTotal := d.limits.MaxTotalBytes - d.usedBytes
	d.mu.Unlock()

	if lstatInfo.Size() > d.limits.MaxFileBytes {
		return nil, "", fmt.Errorf("file %q exceeds max file size (%d bytes)", virtualPath, d.limits.MaxFileBytes)
	}
	if lstatInfo.Size() > remainingTotal {
		return nil, "", fmt.Errorf("total byte budget exceeded reading %q", virtualPath)
	}

	f, err := os.Open(hostPath)
	if err != nil {
		return nil, "", d.sanitizePathErr(err, virtualPath)
	}
	defer f.Close()

	fstatInfo, err := f.Stat()
	if err != nil {
		return nil, "", d.sanitizePathErr(err, virtualPath)
	}
	if !os.SameFile(lstatInfo, fstatInfo) || !fstatInfo.Mode().IsRegular() {
		return nil, "", fmt.Errorf("file identity changed or non-regular on open: %q", virtualPath)
	}

	capBytes := d.limits.MaxFileBytes
	if remainingTotal < capBytes {
		capBytes = remainingTotal
	}
	data, err := io.ReadAll(io.LimitReader(f, capBytes+1))
	if err != nil {
		return nil, "", d.sanitizePathErr(err, virtualPath)
	}
	if int64(len(data)) > d.limits.MaxFileBytes {
		return nil, "", fmt.Errorf("file %q exceeds max file size (%d bytes)", virtualPath, d.limits.MaxFileBytes)
	}

	d.mu.Lock()
	if d.usedFiles >= d.limits.MaxFiles || d.usedBytes+int64(len(data)) > d.limits.MaxTotalBytes {
		d.mu.Unlock()
		return nil, "", fmt.Errorf("session read budget exceeded on %q", virtualPath)
	}
	d.usedFiles++
	d.usedBytes += int64(len(data))
	d.mu.Unlock()

	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

// OpenReadOnlyAt opens a regular file strictly confined to rootDir in O_RDONLY mode
// for bounded random-access page reads, verifying SameFile to close TOCTOU races and
// enforcing the session MaxFiles quota without reading the file into memory.
func (d *DirFS) OpenReadOnlyAt(virtualPath string) (io.ReaderAt, int64, io.Closer, error) {
	hostPath, _, lstatInfo, err := d.resolveConfined(virtualPath)
	if err != nil {
		return nil, 0, nil, err
	}
	if !lstatInfo.Mode().IsRegular() {
		return nil, 0, nil, fmt.Errorf("only regular files readable: %q", virtualPath)
	}
	if lstatInfo.Size() > maxRandomAccessFileBytes {
		return nil, 0, nil, fmt.Errorf("file %q exceeds max random-access size (%d bytes)", virtualPath, maxRandomAccessFileBytes)
	}

	d.mu.Lock()
	if d.usedFiles >= d.limits.MaxFiles {
		d.mu.Unlock()
		return nil, 0, nil, fmt.Errorf("file read budget exceeded (%d files)", d.limits.MaxFiles)
	}
	d.mu.Unlock()

	f, err := os.Open(hostPath)
	if err != nil {
		return nil, 0, nil, d.sanitizePathErr(err, virtualPath)
	}

	fstatInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, nil, d.sanitizePathErr(err, virtualPath)
	}
	if !os.SameFile(lstatInfo, fstatInfo) || !fstatInfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, nil, fmt.Errorf("file identity changed or non-regular on open: %q", virtualPath)
	}
	if fstatInfo.Size() > maxRandomAccessFileBytes {
		_ = f.Close()
		return nil, 0, nil, fmt.Errorf("file %q exceeds max random-access size (%d bytes)", virtualPath, maxRandomAccessFileBytes)
	}

	d.mu.Lock()
	if d.usedFiles >= d.limits.MaxFiles {
		d.mu.Unlock()
		_ = f.Close()
		return nil, 0, nil, fmt.Errorf("file read budget exceeded (%d files)", d.limits.MaxFiles)
	}
	d.usedFiles++
	d.mu.Unlock()

	return f, fstatInfo.Size(), f, nil
}

// ListDir returns regular files, subdirectories, and symlinks (excluding device/socket
// special files) in deterministic lexicographical order. Symlinks have IsSymlink=true,
// IsDir=false, and LinkTarget populated.
func (d *DirFS) ListDir(virtualPath string) ([]DirEntry, error) {
	hostPath, _, info, err := d.resolveConfined(virtualPath)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("not a directory: %q", virtualPath)
	}
	entries, err := os.ReadDir(hostPath)
	if err != nil {
		return nil, d.sanitizePathErr(err, virtualPath)
	}
	out := make([]DirEntry, 0, len(entries))
	for _, ent := range entries {
		fi, err := os.Lstat(filepath.Join(hostPath, ent.Name()))
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(filepath.Join(hostPath, ent.Name()))
			out = append(out, DirEntry{
				Name:       ent.Name(),
				IsDir:      false,
				Size:       fi.Size(),
				IsSymlink:  true,
				LinkTarget: d.sanitizeLinkTarget(target),
			})
			continue
		}
		if !fi.IsDir() && !fi.Mode().IsRegular() {
			continue
		}
		out = append(out, DirEntry{
			Name:  ent.Name(),
			IsDir: fi.IsDir(),
			Size:  fi.Size(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Glob performs a root-confined segment-by-segment path.Match walk with a fail-closed
// MaxGlobMatches cap, returning sorted virtual paths. Symlinks are included/traversed
// only when they resolve safely inside snapshot root (dangling or escaping symlinks are skipped).
func (d *DirFS) Glob(virtualPattern string) ([]string, error) {
	parts, _, err := splitVirtualPath(virtualPattern)
	if err != nil {
		return nil, err
	}
	if len(parts) == 0 {
		return []string{"/"}, nil
	}

	// Validate every glob segment upfront so malformed trailing patterns (e.g. "/nonexistent/[bad")
	// always fail closed rather than silently succeeding when an earlier prefix has zero matches.
	for _, pat := range parts {
		if _, err := path.Match(pat, ""); err != nil {
			return nil, fmt.Errorf("invalid glob segment %q: %w", pat, err)
		}
	}

	current := []string{"/"}
	for idx, pat := range parts {
		isLast := idx == len(parts)-1
		var next []string
		for _, base := range current {
			entries, err := d.ListDir(base)
			if err != nil {
				// Non-existent or non-directory intermediate stops this branch cleanly.
				continue
			}
			for _, ent := range entries {
				matched, err := path.Match(pat, ent.Name)
				if err != nil {
					return nil, err
				}
				if !matched {
					continue
				}
				joined := path.Join(base, ent.Name)
				if ent.IsSymlink {
					_, _, rinfo, rerr := d.resolveConfined(joined)
					if rerr != nil {
						// Dangling, looping, or escaping symlink is skipped.
						continue
					}
					if !isLast && !rinfo.IsDir() {
						continue
					}
					if isLast && !rinfo.IsDir() && !rinfo.Mode().IsRegular() {
						continue
					}
				} else if !isLast && !ent.IsDir {
					continue
				}
				next = append(next, joined)
				if len(next) > d.limits.MaxGlobMatches {
					return nil, fmt.Errorf("glob %q exceeds max matches (%d)", virtualPattern, d.limits.MaxGlobMatches)
				}
			}
		}
		sort.Strings(next)
		current = next
		if len(current) == 0 {
			return nil, nil
		}
	}
	return current, nil
}
