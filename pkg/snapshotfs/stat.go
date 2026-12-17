package snapshotfs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
)

const statEvaluatorName = "evproof-snapshotfs-stat/v1"

type statProvenancePayload struct {
	Kind           string `json:"kind"`
	Path           string `json:"path"`
	Exists         bool   `json:"exists"`
	Type           string `json:"type,omitempty"`
	Size           int64  `json:"size,omitempty"`
	Mode           string `json:"mode,omitempty"`
	ModTimeRFC3339 string `json:"mtime,omitempty"`
	LinkTarget     string `json:"link_target,omitempty"`
	ResolvedPath   string `json:"resolved_path,omitempty"`
	ResolvedType   string `json:"resolved_type,omitempty"`
	ResolvedSize   int64  `json:"resolved_size,omitempty"`
	ResolveError   string `json:"resolve_error,omitempty"`
}

// ObserveStat inspects lstat + chroot-safe symlink resolution metadata (and streaming
// SHA-256 for regular files <= 64 MiB) for virtualPath on sfs, recording an
// observed_raw_excerpt EvidenceAtom in w.
func ObserveStat(w ledger.Writer, sfs SnapshotFS, virtualPath string) (ir.EvidenceAtom, error) {
	if w == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("ledger writer must be non-nil")
	}
	if sfs == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs must be non-nil")
	}
	cleanPath, err := ValidateVirtualPath(virtualPath)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}
	sfsStat, ok := sfs.(StatFS)
	if !ok {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs does not support Stat")
	}

	st, err := sfsStat.Stat(cleanPath)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}

	// Compute streaming SHA-256 only in ObserveStat (never inside DirFS.Stat) so
	// internal metadata probes (e.g. ObserveGrep) do not double-read or consume MaxFiles.
	if st.Exists && st.SHA256 == "" {
		var targetSize int64 = -1
		if st.Type == "file" {
			targetSize = st.Size
		} else if st.Type == "symlink" && st.ResolvedType == "file" && st.ResolveError == "" {
			targetSize = st.ResolvedSize
		}
		if targetSize >= 0 && targetSize <= maxStatHashBytes {
			if rafs, ok := sfs.(ReaderAtFS); ok {
				if ra, sz, closer, oerr := rafs.OpenReadOnlyAt(cleanPath); oerr == nil {
					if sz <= maxStatHashBytes {
						h := sha256.New()
						if _, cerr := io.Copy(h, io.NewSectionReader(ra, 0, sz)); cerr == nil {
							st.SHA256 = hex.EncodeToString(h.Sum(nil))
						}
					}
					_ = closer.Close()
				}
			}
		}
	}

	shaHex := st.SHA256
	if shaHex == "" {
		provBytes, merr := json.Marshal(statProvenancePayload{
			Kind:           "stat",
			Path:           cleanPath,
			Exists:         st.Exists,
			Type:           st.Type,
			Size:           st.Size,
			Mode:           st.Mode,
			ModTimeRFC3339: st.ModTimeRFC3339,
			LinkTarget:     st.LinkTarget,
			ResolvedPath:   st.ResolvedPath,
			ResolvedType:   st.ResolvedType,
			ResolvedSize:   st.ResolvedSize,
			ResolveError:   st.ResolveError,
		})
		if merr != nil {
			return ir.EvidenceAtom{}, fmt.Errorf("marshal stat provenance payload: %w", merr)
		}
		sum := sha256.Sum256(provBytes)
		shaHex = hex.EncodeToString(sum[:])
	}

	existsPol := ir.TruthFalse
	if st.Exists {
		existsPol = ir.TruthTrue
	}

	facts := []ir.Fact{
		{Key: "fs.stat.exists", Value: st.Exists, Polarity: existsPol},
		{Key: "fs.stat.path", Value: cleanPath, Polarity: ir.TruthTrue},
	}
	if st.Exists {
		facts = append(facts,
			ir.Fact{Key: "fs.stat.type", Value: st.Type, Polarity: ir.TruthTrue},
			ir.Fact{Key: "fs.stat.size", Value: st.Size, Polarity: ir.TruthTrue},
			ir.Fact{Key: "fs.stat.mode", Value: st.Mode, Polarity: ir.TruthTrue},
			ir.Fact{Key: "fs.stat.mtime", Value: st.ModTimeRFC3339, Polarity: ir.TruthTrue},
		)
		if st.LinkTarget != "" {
			facts = append(facts, ir.Fact{Key: "fs.stat.link_target", Value: st.LinkTarget, Polarity: ir.TruthTrue})
		}
		if st.ResolvedPath != "" {
			facts = append(facts, ir.Fact{Key: "fs.stat.resolved_path", Value: st.ResolvedPath, Polarity: ir.TruthTrue})
		}
		if st.ResolvedType != "" {
			facts = append(facts, ir.Fact{Key: "fs.stat.resolved_type", Value: st.ResolvedType, Polarity: ir.TruthTrue})
		}
		if st.ResolvedType == "file" {
			facts = append(facts, ir.Fact{Key: "fs.stat.resolved_size", Value: st.ResolvedSize, Polarity: ir.TruthTrue})
		}
		if st.SHA256 != "" {
			facts = append(facts, ir.Fact{Key: "fs.stat.sha256", Value: st.SHA256, Polarity: ir.TruthTrue})
		}
		if st.ResolveError != "" {
			facts = append(facts, ir.Fact{Key: "fs.stat.resolve_error", Value: st.ResolveError, Polarity: ir.TruthTrue})
		}
	}

	atom := ir.EvidenceAtom{
		Plane:    sfs.Plane(),
		Strength: ir.StrengthObservedRawExcerpt,
		Subject: ir.Subject{
			TargetID:  sfs.RootID(),
			Component: "filesystem",
		},
		Provenance: ir.Provenance{
			Path:          cleanPath,
			ContentSHA256: shaHex,
			Evaluator:     statEvaluatorName,
		},
		Facts: facts,
	}
	return w.Append(atom)
}
