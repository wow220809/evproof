package ledger

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/wow220809/evproof/pkg/ir"
)

const (
	MaxJSONLLineBytes = 4 << 20  // 4 MiB per atom line
	MaxJSONLFileBytes = 64 << 20 // 64 MiB per ledger file
)

// Reader exposes read-only access to the Ledger for untrusted AI agents, MCP, and Verifier.
type Reader interface {
	Get(id string) (ir.EvidenceAtom, bool)
	List() []ir.EvidenceAtom
	VerifyIntegrity(atom ir.EvidenceAtom) error
}

// Writer is held exclusively by trusted Layer 1 evaluators / adapters.
type Writer interface {
	Append(atom ir.EvidenceAtom) (ir.EvidenceAtom, error)
}

// Ledger is a thread-safe, append-only, content-addressed EvidenceAtom store.
type Ledger struct {
	mu      sync.RWMutex
	hmacKey []byte
	order   []string
	atoms   map[string]ir.EvidenceAtom
}

// New creates an empty append-only Ledger with an optional session HMAC key.
func New(hmacKey []byte) *Ledger {
	var keyCopy []byte
	if len(hmacKey) > 0 {
		keyCopy = append([]byte(nil), hmacKey...)
	}
	return &Ledger{
		hmacKey: keyCopy,
		atoms:   make(map[string]ir.EvidenceAtom),
	}
}

// Append normalizes, validates, content-addresses, signs, and stores an EvidenceAtom.
func (l *Ledger) Append(atom ir.EvidenceAtom) (ir.EvidenceAtom, error) {
	norm, err := ir.NormalizeAtom(atom)
	if err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("normalize atom: %w", err)
	}
	if err := ir.ValidateAtomFields(norm); err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("validate atom: %w", err)
	}
	digest, err := ir.ComputeDigest(norm)
	if err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("compute digest: %w", err)
	}
	norm.Digest = digest
	norm.ID = ir.DeriveEvidenceID(digest)

	l.mu.Lock()
	defer l.mu.Unlock()

	sig, err := ir.ComputeHMAC(norm, l.hmacKey)
	if err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("compute hmac: %w", err)
	}
	norm.Signature = sig

	if existing, exists := l.atoms[norm.ID]; exists {
		if existing.Digest != norm.Digest {
			return ir.EvidenceAtom{}, fmt.Errorf("evidence id collision for %s", norm.ID)
		}
		return ir.CloneAtom(existing), nil
	}

	l.atoms[norm.ID] = norm
	l.order = append(l.order, norm.ID)
	return ir.CloneAtom(norm), nil
}

// Get returns a deep copy of the atom with the given ID.
func (l *Ledger) Get(id string) (ir.EvidenceAtom, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	a, ok := l.atoms[id]
	if !ok {
		return ir.EvidenceAtom{}, false
	}
	return ir.CloneAtom(a), true
}

// List returns deep copies of all stored atoms in append order.
func (l *Ledger) List() []ir.EvidenceAtom {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]ir.EvidenceAtom, 0, len(l.order))
	for _, id := range l.order {
		out = append(out, ir.CloneAtom(l.atoms[id]))
	}
	return out
}

// VerifyIntegrity recomputes the canonical SHA-256 digest, checks the derived ID,
// and verifies the session HMAC signature (when configured).
func (l *Ledger) VerifyIntegrity(atom ir.EvidenceAtom) error {
	digest, err := ir.ComputeDigest(atom)
	if err != nil {
		return fmt.Errorf("compute digest: %w", err)
	}
	if atom.Digest != digest {
		return fmt.Errorf("digest mismatch: stored=%s computed=%s", atom.Digest, digest)
	}
	expectedID := ir.DeriveEvidenceID(digest)
	if atom.ID != expectedID {
		return fmt.Errorf("evidence_id mismatch: stored=%s expected=%s", atom.ID, expectedID)
	}
	l.mu.RLock()
	key := l.hmacKey
	l.mu.RUnlock()
	if err := ir.VerifyHMAC(atom, key); err != nil {
		return err
	}
	return nil
}

// SaveJSONL writes all stored atoms atomically to path using a unique temporary file
// in the target directory (safe under concurrent saves, no leaked tmp files on error).
func (l *Ledger) SaveJSONL(path string) error {
	atoms := l.List()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, a := range atoms {
		if err := enc.Encode(a); err != nil {
			return fmt.Errorf("encode atom %s: %w", a.ID, err)
		}
	}

	dir := filepath.Dir(path)
	tmpFile, err := os.CreateTemp(dir, ".evproof-ledger-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(buf.Bytes()); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// LoadJSONL loads an append-only JSONL ledger, enforcing file/line size bounds,
// rejecting trailing JSON tokens, and re-verifying ValidateAtomFields + Digest + HMAC
// on every record (fail-closed).
func LoadJSONL(path string, hmacKey []byte) (*Ledger, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > MaxJSONLFileBytes {
		return nil, fmt.Errorf("ledger file %s exceeds %d byte limit", path, MaxJSONLFileBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return LoadJSONLReader(f, hmacKey, MaxJSONLLineBytes, MaxJSONLFileBytes)
}

// LoadJSONLReader reads and validates JSONL atoms from r with explicit line and total byte caps.
func LoadJSONLReader(r io.Reader, hmacKey []byte, maxLineBytes, maxTotalBytes int) (*Ledger, error) {
	l := New(hmacKey)
	br := bufio.NewReaderSize(r, 64*1024)
	lineNo := 0
	totalRead := 0
	for {
		line, err := readBoundedLine(br, maxLineBytes)
		if errors.Is(err, io.EOF) && len(line) == 0 {
			break
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("line %d: %w", lineNo+1, err)
		}
		totalRead += len(line)
		if totalRead > maxTotalBytes {
			return nil, fmt.Errorf("ledger stream exceeds %d byte limit", maxTotalBytes)
		}
		lineNo++
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}

		var atom ir.EvidenceAtom
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if derr := dec.Decode(&atom); derr != nil {
			return nil, fmt.Errorf("line %d: decode atom: %w", lineNo, derr)
		}
		var trailing any
		if terr := dec.Decode(&trailing); !errors.Is(terr, io.EOF) {
			return nil, fmt.Errorf("line %d: unexpected trailing JSON content", lineNo)
		}

		norm, nerr := ir.NormalizeAtom(atom)
		if nerr != nil {
			return nil, fmt.Errorf("line %d: normalize atom: %w", lineNo, nerr)
		}
		if verr := ir.ValidateAtomFields(norm); verr != nil {
			return nil, fmt.Errorf("line %d: validate atom: %w", lineNo, verr)
		}
		if ierr := l.VerifyIntegrity(norm); ierr != nil {
			return nil, fmt.Errorf("line %d (%s): integrity failed: %w", lineNo, norm.ID, ierr)
		}

		if existing, exists := l.atoms[norm.ID]; exists {
			if existing.Digest != norm.Digest {
				return nil, fmt.Errorf("line %d: evidence id collision for %s", lineNo, norm.ID)
			}
		} else {
			l.atoms[norm.ID] = norm
			l.order = append(l.order, norm.ID)
		}

		if errors.Is(err, io.EOF) {
			break
		}
	}
	return l, nil
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(out)+len(frag) > maxBytes {
			return nil, fmt.Errorf("line exceeds %d byte limit", maxBytes)
		}
		out = append(out, frag...)
		if err == nil {
			return out, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return out, err
	}
}
