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
)

// DirEntry describes a single entry in a virtual directory.
type DirEntry struct {
	Name  string
	IsDir bool
	Size  int64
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
// It resolves rootDir once at construction and refuses symlinks on EVERY component
// beneath rootDir, preventing traversal or symlink escape to the host filesystem.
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

// resolveConfined walks each component beneath d.rootReal using os.Lstat, refusing
// any symlink (intermediate or leaf) fail-closed.
func (d *DirFS) resolveConfined(virtualPath string) (hostPath string, lstatInfo os.FileInfo, err error) {
	parts, _, err := splitVirtualPath(virtualPath)
	if err != nil {
		return "", nil, err
	}
	cur := d.rootReal
	if len(parts) == 0 {
		info, err := os.Lstat(cur)
		if err != nil {
			return "", nil, d.sanitizePathErr(err, "/")
		}
		return cur, info, nil
	}
	for i, seg := range parts {
		cur = filepath.Join(cur, seg)
		vstep := "/" + strings.Join(parts[:i+1], "/")
		info, err := os.Lstat(cur)
		if err != nil {
			return "", nil, d.sanitizePathErr(err, vstep)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", nil, fmt.Errorf("symlink refused at %q", vstep)
		}
		if i < len(parts)-1 && !info.IsDir() {
			return "", nil, fmt.Errorf("non-directory intermediate component at %q", vstep)
		}
		lstatInfo = info
	}
	return cur, lstatInfo, nil
}

// ReadFile reads a bounded regular file confined to rootDir, verifies SameFile to close
// TOCTOU races, updates session budgets, and returns the raw bytes + lowercase SHA-256 hex.
func (d *DirFS) ReadFile(virtualPath string) ([]byte, string, error) {
	hostPath, lstatInfo, err := d.resolveConfined(virtualPath)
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
	hostPath, lstatInfo, err := d.resolveConfined(virtualPath)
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

// ListDir returns regular files and subdirectories (excluding symlinks and special files)
// in deterministic lexicographical order.
func (d *DirFS) ListDir(virtualPath string) ([]DirEntry, error) {
	hostPath, info, err := d.resolveConfined(virtualPath)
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
		mode := ent.Type()
		if mode&os.ModeSymlink != 0 {
			continue
		}
		if !mode.IsDir() && !mode.IsRegular() {
			continue
		}
		fi, err := os.Lstat(filepath.Join(hostPath, ent.Name()))
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || (!fi.IsDir() && !fi.Mode().IsRegular()) {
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

// Glob performs a root-confined, symlink-refusing segment-by-segment path.Match
// walk with a fail-closed MaxGlobMatches cap, returning sorted virtual paths.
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
				if !isLast && !ent.IsDir {
					continue
				}
				matched, err := path.Match(pat, ent.Name)
				if err != nil {
					return nil, err
				}
				if matched {
					joined := path.Join(base, ent.Name)
					next = append(next, joined)
					if len(next) > d.limits.MaxGlobMatches {
						return nil, fmt.Errorf("glob %q exceeds max matches (%d)", virtualPattern, d.limits.MaxGlobMatches)
					}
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
