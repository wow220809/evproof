package k8setcd

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

const (
	evaluatorName           = "evproof-k8setcd-routes/v1"
	defaultDBPath           = "/var/lib/etcd/member/snap/db"
	defaultPageLimit        = 50
	maxPageLimit            = 200
	maxResponseObjectsBytes = 1536 * 1024 // 1.5 MiB cap well below ledger.MaxJSONLLineBytes (4 MiB)
)

// Options configures offline read-only Kubernetes etcd routing extraction over SnapshotFS.
type Options struct {
	DBPath       string // defaults to /var/lib/etcd/member/snap/db
	PrefixFilter string // optional; MUST be a strict sub-prefix of the compile-time routing allowlist
	Offset       int    // 0-based sorted object offset (default 0)
	Limit        int    // max objects to return (0 -> default 50, max 200)
}

// Evaluate opens an offline etcd BoltDB snapshot read-only via SnapshotFS ReaderAtFS,
// replays MVCC PUT/DELETE revisions exclusively for compile-time allowlisted Kubernetes
// routing prefixes (never decoding /registry/secrets/ or arbitrary cluster objects),
// and appends a deterministic StrengthConfiguredIntent EvidenceAtom to w.
func Evaluate(w ledger.Writer, sfs snapshotfs.SnapshotFS, opts Options) (ir.EvidenceAtom, error) {
	if w == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("ledger writer must be non-nil")
	}
	if sfs == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs must be non-nil")
	}
	rafs, ok := sfs.(snapshotfs.ReaderAtFS)
	if !ok {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs does not support read-only random-access (ReaderAtFS)")
	}

	rawDBPath := strings.TrimSpace(opts.DBPath)
	if rawDBPath == "" {
		rawDBPath = defaultDBPath
	}
	cleanDBPath, err := snapshotfs.ValidateVirtualPath(rawDBPath)
	if err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("invalid db_path: %w", err)
	}
	if err := validatePrefixFilter(opts.PrefixFilter); err != nil {
		return ir.EvidenceAtom{}, err
	}
	if opts.Offset < 0 {
		return ir.EvidenceAtom{}, fmt.Errorf("offset must be >= 0, got %d", opts.Offset)
	}
	limit := opts.Limit
	if limit == 0 {
		limit = defaultPageLimit
	}
	if limit < 1 || limit > maxPageLimit {
		return ir.EvidenceAtom{}, fmt.Errorf("limit must be between 1 and %d, got %d", maxPageLimit, limit)
	}

	r, fileSize, closer, err := rafs.OpenReadOnlyAt(cleanDBPath)
	if err != nil {
		return appendErrorAtom(w, sfs, cleanDBPath, "ETCD_DB_UNREADABLE", fmt.Sprintf("open etcd db %q: %v", cleanDBPath, err))
	}
	defer closer.Close()

	br, err := openBoltReader(r, fileSize)
	if err != nil {
		return appendErrorAtom(w, sfs, cleanDBPath, "ETCD_DB_UNREADABLE", fmt.Sprintf("parse BoltDB meta %q: %v", cleanDBPath, err))
	}

	active := make(map[string]decodedRouteObject)
	var (
		totalScanned        int64
		mvccDecodeFailCount int
		activeBytes         int
		budgetExceeded      bool
	)

	keyBucketFound, err := br.walkKeyBucket(func(revKey, rawVal []byte) error {
		totalScanned++
		isMVCC, isTombstone := classifyRevKey(revKey)
		if !isMVCC {
			return nil
		}
		keySlice, modRev, valSlice, serr := scanMVCCKeyValue(rawVal)
		if serr != nil {
			// Record decode failure so a corrupted MVCC record fails closed via CoverageGap.
			mvccDecodeFailCount++
			return nil
		}
		matchedPrefix, allowed := isAllowlistedKey(keySlice)
		if !allowed {
			return nil
		}
		if opts.PrefixFilter != "" && !strings.HasPrefix(string(keySlice), opts.PrefixFilter) {
			return nil
		}

		keyStr := string(keySlice)
		if isTombstone {
			if prev, exists := active[keyStr]; exists {
				activeBytes -= len(prev.ContentJSON) + len(prev.EtcdKey)
				delete(active, keyStr)
			}
			return nil
		}

		obj := decodeAndSanitizeK8sValue(keyStr, matchedPrefix, modRev, valSlice)
		objBytes := len(obj.ContentJSON) + len(obj.EtcdKey)
		if prev, exists := active[keyStr]; exists {
			prevBytes := len(prev.ContentJSON) + len(prev.EtcdKey)
			if activeBytes-prevBytes+objBytes > maxActiveBytes {
				budgetExceeded = true
				return nil
			}
			activeBytes = activeBytes - prevBytes + objBytes
			active[keyStr] = obj
			return nil
		}
		if len(active) >= maxActiveEntries || activeBytes+objBytes > maxActiveBytes {
			budgetExceeded = true
			return nil
		}
		active[keyStr] = obj
		activeBytes += objBytes
		return nil
	})
	if err != nil {
		return appendErrorAtom(w, sfs, cleanDBPath, "ETCD_DB_UNREADABLE", fmt.Sprintf("walk etcd key bucket %q: %v", cleanDBPath, err))
	}
	if !keyBucketFound {
		return appendErrorAtom(w, sfs, cleanDBPath, "ETCD_KEY_BUCKET_MISSING", fmt.Sprintf("BoltDB %q does not contain an etcd 'key' bucket", cleanDBPath))
	}

	allKeys := sortedKeys(active)
	countsByPrefix := make(map[string]any)
	var decodeFailCount int
	var truncObjCount int
	for _, k := range allKeys {
		obj := active[k]
		if cur, ok := countsByPrefix[obj.MatchedPrefix].(int64); ok {
			countsByPrefix[obj.MatchedPrefix] = cur + 1
		} else {
			countsByPrefix[obj.MatchedPrefix] = int64(1)
		}
		if obj.DecodeErr != "" {
			decodeFailCount++
		}
		if obj.Truncated {
			truncObjCount++
		}
	}

	totalAllowlisted := len(allKeys)
	start := opts.Offset
	if start > totalAllowlisted {
		start = totalAllowlisted
	}
	end := start + limit
	if end > totalAllowlisted {
		end = totalAllowlisted
	}

	objects := make([]any, 0, end-start)
	usedRespBytes := 0
	actualEnd := start
	for i := start; i < end; i++ {
		obj := active[allKeys[i]]
		entryBytes := len(obj.ContentJSON) + len(obj.EtcdKey) + 128
		if len(objects) > 0 && usedRespBytes+entryBytes > maxResponseObjectsBytes {
			break
		}
		entry := map[string]any{
			"etcd_key":     obj.EtcdKey,
			"kind":         obj.Kind,
			"api_version":  obj.APIVersion,
			"namespace":    obj.Namespace,
			"name":         obj.Name,
			"mod_revision": obj.ModRevision,
			"content_json": obj.ContentJSON,
		}
		if obj.Truncated {
			entry["truncated"] = true
		}
		if obj.DecodeErr != "" {
			entry["decode_error"] = obj.DecodeErr
		}
		objects = append(objects, entry)
		usedRespBytes += entryBytes
		actualEnd = i + 1
	}

	hasMore := actualEnd < totalAllowlisted
	nextOffset := int64(0)
	if hasMore {
		nextOffset = int64(actualEnd)
	}

	var gaps []ir.CoverageGap
	if opts.PrefixFilter != "" {
		gaps = append(gaps, ir.CoverageGap{
			ID:          "gap-etcd-routes-filtered",
			Code:        "ETCD_ROUTES_FILTERED",
			Scope:       cleanDBPath,
			Reason:      fmt.Sprintf("results filtered to prefix %q; other allowlisted routing prefixes were excluded", opts.PrefixFilter),
			AffectsKeys: []string{"k8s.etcd.objects", "k8s.etcd.allowlisted_total", "k8s.etcd.counts_by_prefix"},
			Blocking:    true,
		})
	}
	if opts.Offset > 0 || hasMore {
		gaps = append(gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-etcd-paginated-%d-%d", opts.Offset, actualEnd),
			Code:        "ETCD_ROUTES_PAGINATED",
			Scope:       cleanDBPath,
			Reason:      fmt.Sprintf("returned %d of %d active allowlisted routing objects (offset=%d, has_more=%v)", len(objects), totalAllowlisted, opts.Offset, hasMore),
			AffectsKeys: []string{"k8s.etcd.objects"},
			Blocking:    true,
		})
	}
	if mvccDecodeFailCount > 0 {
		gaps = append(gaps, ir.CoverageGap{
			ID:          "gap-etcd-mvcc-decode-failed",
			Code:        "ETCD_MVCC_DECODE_FAILED",
			Scope:       cleanDBPath,
			Reason:      fmt.Sprintf("%d MVCC record(s) in etcd 'key' bucket failed protobuf decoding", mvccDecodeFailCount),
			AffectsKeys: []string{"k8s.etcd.objects", "k8s.etcd.allowlisted_total"},
			Blocking:    true,
		})
	}
	if budgetExceeded {
		gaps = append(gaps, ir.CoverageGap{
			ID:          "gap-etcd-active-budget-exceeded",
			Code:        "ETCD_ACTIVE_BUDGET_EXCEEDED",
			Scope:       cleanDBPath,
			Reason:      fmt.Sprintf("allowlisted objects exceeded retained memory/entry budget (%d entries / %d bytes)", maxActiveEntries, maxActiveBytes),
			AffectsKeys: []string{"k8s.etcd.objects", "k8s.etcd.allowlisted_total"},
			Blocking:    true,
		})
	}
	if truncObjCount > 0 {
		gaps = append(gaps, ir.CoverageGap{
			ID:          "gap-etcd-object-truncated",
			Code:        "ETCD_OBJECT_TRUNCATED",
			Scope:       cleanDBPath,
			Reason:      fmt.Sprintf("%d allowlisted object(s) exceeded %d byte single-object cap and were truncated", truncObjCount, maxSingleObjectBytes),
			AffectsKeys: []string{"k8s.etcd.objects"},
			Blocking:    true,
		})
	}
	if decodeFailCount > 0 {
		gaps = append(gaps, ir.CoverageGap{
			ID:          "gap-etcd-entry-decode-failed",
			Code:        "ETCD_ENTRY_DECODE_FAILED",
			Scope:       cleanDBPath,
			Reason:      fmt.Sprintf("%d allowlisted etcd object(s) could not be decoded cleanly", decodeFailCount),
			AffectsKeys: []string{"k8s.etcd.objects"},
			Blocking:    true,
		})
	}

	atom := ir.EvidenceAtom{
		Plane:    sfs.Plane(),
		Strength: ir.StrengthConfiguredIntent,
		Subject: ir.Subject{
			TargetID:  sfs.RootID(),
			Component: "k8s-etcd",
		},
		Provenance: ir.Provenance{
			Path:          cleanDBPath,
			ContentSHA256: computeMetaProvenanceSHA256(cleanDBPath, fileSize, br.meta.rawMeta[:]),
			Evaluator:     evaluatorName,
		},
		Facts: []ir.Fact{
			{
				Key:      "k8s.etcd.db_valid",
				Value:    true,
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "k8s.etcd.txid",
				Value:    int64(br.meta.txid),
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "k8s.etcd.total_entries_scanned",
				Value:    totalScanned,
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "k8s.etcd.allowlisted_total",
				Value:    int64(totalAllowlisted),
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "k8s.etcd.counts_by_prefix",
				Value:    countsByPrefix,
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "k8s.etcd.returned_count",
				Value:    int64(len(objects)),
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "k8s.etcd.has_more",
				Value:    hasMore,
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "k8s.etcd.next_offset",
				Value:    nextOffset,
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "k8s.etcd.prefix_filter",
				Value:    opts.PrefixFilter,
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "k8s.etcd.objects",
				Value:    objects,
				Polarity: ir.TruthTrue,
			},
		},
		CoverageGaps: gaps,
	}
	return w.Append(atom)
}

func appendErrorAtom(w ledger.Writer, sfs snapshotfs.SnapshotFS, cleanDBPath, gapCode, reason string) (ir.EvidenceAtom, error) {
	sum := sha256.Sum256([]byte("k8setcd:error:v1\x00" + cleanDBPath + "\x00" + gapCode))
	atom := ir.EvidenceAtom{
		Plane:    sfs.Plane(),
		Strength: ir.StrengthConfiguredIntent,
		Subject: ir.Subject{
			TargetID:  sfs.RootID(),
			Component: "k8s-etcd",
		},
		Provenance: ir.Provenance{
			Path:          cleanDBPath,
			ContentSHA256: hex.EncodeToString(sum[:]),
			Evaluator:     evaluatorName,
		},
		Facts: []ir.Fact{
			{
				Key:      "k8s.etcd.db_valid",
				Value:    false,
				Polarity: ir.TruthFalse,
			},
			{
				Key:      "k8s.etcd.allowlisted_total",
				Value:    int64(0),
				Polarity: ir.TruthUnknown,
			},
			{
				Key:      "k8s.etcd.returned_count",
				Value:    int64(0),
				Polarity: ir.TruthUnknown,
			},
			{
				Key:      "k8s.etcd.has_more",
				Value:    false,
				Polarity: ir.TruthUnknown,
			},
			{
				Key:      "k8s.etcd.next_offset",
				Value:    int64(0),
				Polarity: ir.TruthUnknown,
			},
			{
				Key:      "k8s.etcd.objects",
				Value:    []any{},
				Polarity: ir.TruthUnknown,
			},
		},
		CoverageGaps: []ir.CoverageGap{
			{
				ID:          "gap-" + strings.ToLower(strings.ReplaceAll(gapCode, "_", "-")),
				Code:        gapCode,
				Scope:       cleanDBPath,
				Reason:      reason,
				AffectsKeys: []string{"k8s.etcd.db_valid", "k8s.etcd.objects"},
				Blocking:    true,
			},
		},
	}
	return w.Append(atom)
}

// computeMetaProvenanceSHA256 derives an O(1) deterministic 64-char SHA-256 provenance digest
// from the virtual path, file size, and winning BoltDB meta page bytes without loading a
// multi-GiB BoltDB file into memory.
func computeMetaProvenanceSHA256(cleanDBPath string, fileSize int64, winningMeta []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte("k8setcd:v1\x00"))
	_, _ = h.Write([]byte(cleanDBPath))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(fileSize, 10)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(winningMeta)
	return hex.EncodeToString(h.Sum(nil))
}
