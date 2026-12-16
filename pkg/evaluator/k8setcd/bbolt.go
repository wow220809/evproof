package k8setcd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
)

// BoltDB v2 on-disk layout constants (64-bit little-endian Linux x86_64/arm64).
// Cross-referenced with go.etcd.io/bbolt/internal/common/{page,meta,bucket}.go.
const (
	bboltMagic   uint32 = 0xED0CDAED
	bboltVersion uint32 = 2

	pageHeaderSize = 16 // id(8) + flags(2) + count(2) + overflow(4)
	metaSize       = 64 // magic(4)+ver(4)+pageSize(4)+flags(4)+root(16)+freelist(8)+pgid(8)+txid(8)+checksum(8)
	inBucketSize   = 16 // root(8) + sequence(8)
	branchElemSize = 16 // pos(4) + ksize(4) + pgid(8)
	leafElemSize   = 16 // flags(4) + pos(4) + ksize(4) + vsize(4)

	flagBranch     uint16 = 0x01
	flagLeaf       uint16 = 0x02
	flagMeta       uint16 = 0x04
	leafFlagBucket uint32 = 0x01

	minPageSize      uint32 = 4096
	maxPageSize      uint32 = 65536
	maxPageSpanBytes uint64 = 16 << 20 // 16 MiB cap per page+overflow span (bounded by bytes, not page count)
	maxTreeDepth            = 32
	maxPagesVisited         = 4_500_000 // covers up to ~18 GiB at 4 KiB pages (matching DirFS 16 GiB cap)
)

type boltMeta struct {
	pageSize uint32
	rootPgid uint64
	pgid     uint64 // high water mark
	txid     uint64
	rawMeta  [metaSize]byte
}

type boltReader struct {
	r            io.ReaderAt
	fileSize     int64
	meta         boltMeta
	pagesVisited int
}

func openBoltReader(r io.ReaderAt, fileSize int64) (*boltReader, error) {
	if r == nil {
		return nil, fmt.Errorf("nil ReaderAt")
	}
	if fileSize < int64(minPageSize*2) {
		return nil, fmt.Errorf("file too small for BoltDB (%d bytes)", fileSize)
	}

	m0, ok0 := readValidMetaAt(r, fileSize, 0, 0, 0)
	var m1 boltMeta
	var ok1 bool
	if ok0 {
		m1, ok1 = readValidMetaAt(r, fileSize, int64(m0.pageSize), 1, m0.pageSize)
	} else {
		// Meta page 0 is corrupt: probe power-of-2 page sizes for a valid meta page 1.
		for ps := minPageSize; ps <= maxPageSize; ps <<= 1 {
			if cand, ok := readValidMetaAt(r, fileSize, int64(ps), 1, ps); ok {
				m1 = cand
				ok1 = true
				break
			}
		}
	}

	var chosen boltMeta
	switch {
	case ok0 && ok1:
		if m1.txid > m0.txid {
			chosen = m1
		} else {
			chosen = m0
		}
	case ok0:
		chosen = m0
	case ok1:
		chosen = m1
	default:
		return nil, fmt.Errorf("no valid BoltDB meta page found (magic/version/checksum mismatch)")
	}

	if chosen.txid > math.MaxInt64 {
		return nil, fmt.Errorf("BoltDB txid %d exceeds int64 range", chosen.txid)
	}

	return &boltReader{
		r:        r,
		fileSize: fileSize,
		meta:     chosen,
	}, nil
}

func readAtExact(r io.ReaderAt, buf []byte, off int64) error {
	n, err := r.ReadAt(buf, off)
	if n == len(buf) && (err == nil || errors.Is(err, io.EOF)) {
		return nil
	}
	if err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

func isValidPageSize(ps uint32) bool {
	return ps >= minPageSize && ps <= maxPageSize && (ps&(ps-1)) == 0
}

func readValidMetaAt(r io.ReaderAt, fileSize int64, offset int64, expectedID uint64, expectedPageSize uint32) (boltMeta, bool) {
	if offset < 0 || offset+pageHeaderSize+metaSize > fileSize {
		return boltMeta{}, false
	}
	var hdrMeta [pageHeaderSize + metaSize]byte
	if err := readAtExact(r, hdrMeta[:], offset); err != nil {
		return boltMeta{}, false
	}
	id := binary.LittleEndian.Uint64(hdrMeta[0:8])
	flags := binary.LittleEndian.Uint16(hdrMeta[8:10])
	if id != expectedID || flags != flagMeta {
		return boltMeta{}, false
	}

	m := hdrMeta[pageHeaderSize : pageHeaderSize+metaSize]
	magic := binary.LittleEndian.Uint32(m[0:4])
	version := binary.LittleEndian.Uint32(m[4:8])
	pageSize := binary.LittleEndian.Uint32(m[8:12])
	rootPgid := binary.LittleEndian.Uint64(m[16:24])
	highWater := binary.LittleEndian.Uint64(m[40:48])
	txid := binary.LittleEndian.Uint64(m[48:56])
	storedSum := binary.LittleEndian.Uint64(m[56:64])

	if magic != bboltMagic || version != bboltVersion || !isValidPageSize(pageSize) {
		return boltMeta{}, false
	}
	if expectedPageSize != 0 && pageSize != expectedPageSize {
		return boltMeta{}, false
	}
	h := fnv.New64a()
	_, _ = h.Write(m[0:56])
	if h.Sum64() != storedSum {
		return boltMeta{}, false
	}
	if highWater < 2 || rootPgid < 2 || rootPgid >= highWater {
		return boltMeta{}, false
	}
	// Overflow-safe check: highWater * pageSize <= uint64(fileSize).
	if highWater > uint64(fileSize)/uint64(pageSize) {
		return boltMeta{}, false
	}

	var rawCopy [metaSize]byte
	copy(rawCopy[:], m)
	return boltMeta{
		pageSize: pageSize,
		rootPgid: rootPgid,
		pgid:     highWater,
		txid:     txid,
		rawMeta:  rawCopy,
	}, true
}

func (b *boltReader) readPage(pgid uint64) ([]byte, uint16, uint16, error) {
	if pgid < 2 || pgid >= b.meta.pgid {
		return nil, 0, 0, fmt.Errorf("pgid %d out of range [2, %d)", pgid, b.meta.pgid)
	}
	ps := uint64(b.meta.pageSize)
	if pgid > uint64(math.MaxInt64)/ps {
		return nil, 0, 0, fmt.Errorf("pgid %d offset overflow", pgid)
	}
	off := int64(pgid * ps)
	if off < 0 || uint64(b.fileSize)-uint64(off) < ps {
		return nil, 0, 0, fmt.Errorf("pgid %d exceeds file size %d", pgid, b.fileSize)
	}

	var hdr [pageHeaderSize]byte
	if err := readAtExact(b.r, hdr[:], off); err != nil {
		return nil, 0, 0, fmt.Errorf("read page %d header: %w", pgid, err)
	}
	selfID := binary.LittleEndian.Uint64(hdr[0:8])
	flags := binary.LittleEndian.Uint16(hdr[8:10])
	count := binary.LittleEndian.Uint16(hdr[10:12])
	overflow := binary.LittleEndian.Uint32(hdr[12:16])

	if selfID != pgid {
		return nil, 0, 0, fmt.Errorf("page %d self-id mismatch: got %d", pgid, selfID)
	}
	if flags != flagBranch && flags != flagLeaf {
		return nil, 0, 0, fmt.Errorf("page %d unexpected flags 0x%x", pgid, flags)
	}

	spanPages := uint64(overflow) + 1
	if spanPages > maxPageSpanBytes/ps {
		return nil, 0, 0, fmt.Errorf("page %d overflow span (%d pages) exceeds %d byte cap", pgid, spanPages, maxPageSpanBytes)
	}
	totalBytes := spanPages * ps
	if pgid+spanPages > b.meta.pgid || totalBytes > uint64(b.fileSize)-uint64(off) {
		return nil, 0, 0, fmt.Errorf("page %d span (%d bytes) exceeds file bounds", pgid, totalBytes)
	}

	buf := make([]byte, totalBytes)
	if err := readAtExact(b.r, buf, off); err != nil {
		return nil, 0, 0, fmt.Errorf("read page %d (%d bytes): %w", pgid, totalBytes, err)
	}
	return buf, flags, count, nil
}

// findSubBucket searches the root bucket for a sub-bucket named target (e.g. "key").
// Returns (rootPgid, inlinePageBytes, found, err). For inline buckets, rootPgid == 0
// and inlinePageBytes contains the inline leaf page starting at offset 0.
func (b *boltReader) findSubBucket(target []byte) (uint64, []byte, bool, error) {
	ancestors := make(map[uint64]struct{})
	return b.searchSubBucketPage(b.meta.rootPgid, target, 0, ancestors)
}

func (b *boltReader) searchSubBucketPage(pgid uint64, target []byte, depth int, ancestors map[uint64]struct{}) (uint64, []byte, bool, error) {
	if depth > maxTreeDepth {
		return 0, nil, false, fmt.Errorf("root bucket tree depth exceeded %d", maxTreeDepth)
	}
	if _, seen := ancestors[pgid]; seen {
		return 0, nil, false, fmt.Errorf("cycle detected at root bucket page %d", pgid)
	}
	if b.pagesVisited >= maxPagesVisited {
		return 0, nil, false, fmt.Errorf("visited page limit (%d) exceeded", maxPagesVisited)
	}
	b.pagesVisited++
	ancestors[pgid] = struct{}{}
	defer delete(ancestors, pgid)

	buf, flags, count, err := b.readPage(pgid)
	if err != nil {
		return 0, nil, false, err
	}

	switch flags {
	case flagLeaf:
		for i := 0; i < int(count); i++ {
			k, v, eFlags, err := leafElementAt(buf, i)
			if err != nil {
				return 0, nil, false, fmt.Errorf("root leaf page %d elem %d: %w", pgid, i, err)
			}
			cmp := bytes.Compare(k, target)
			if cmp == 0 {
				if eFlags&leafFlagBucket == 0 {
					return 0, nil, false, fmt.Errorf("root entry %q is not a bucket", string(target))
				}
				if len(v) < inBucketSize {
					return 0, nil, false, fmt.Errorf("bucket %q header truncated (%d bytes)", string(target), len(v))
				}
				subRoot := binary.LittleEndian.Uint64(v[0:8])
				if subRoot == 0 {
					if len(v) < inBucketSize+pageHeaderSize {
						return 0, nil, false, fmt.Errorf("inline bucket %q truncated (%d bytes)", string(target), len(v))
					}
					inline := make([]byte, len(v)-inBucketSize)
					copy(inline, v[inBucketSize:])
					return 0, inline, true, nil
				}
				if subRoot < 2 || subRoot >= b.meta.pgid {
					return 0, nil, false, fmt.Errorf("bucket %q root pgid %d out of range", string(target), subRoot)
				}
				return subRoot, nil, true, nil
			}
			if cmp > 0 {
				return 0, nil, false, nil
			}
		}
		return 0, nil, false, nil

	case flagBranch:
		if count == 0 {
			return 0, nil, false, nil
		}
		// Find the last branch element whose key <= target (standard B+tree descent).
		chosen := 0
		for i := 0; i < int(count); i++ {
			k, _, err := branchElementAt(buf, i)
			if err != nil {
				return 0, nil, false, fmt.Errorf("root branch page %d elem %d: %w", pgid, i, err)
			}
			if i == 0 || bytes.Compare(k, target) <= 0 {
				chosen = i
			} else {
				break
			}
		}
		_, childPgid, err := branchElementAt(buf, chosen)
		if err != nil {
			return 0, nil, false, err
		}
		return b.searchSubBucketPage(childPgid, target, depth+1, ancestors)

	default:
		return 0, nil, false, fmt.Errorf("unexpected page flags 0x%x on page %d", flags, pgid)
	}
}

// walkKeyBucket streams all non-sub-bucket leaf (key, value) pairs in bucket "key"
// in ascending B+tree key order.
func (b *boltReader) walkKeyBucket(fn func(k, v []byte) error) (bool, error) {
	subRoot, inlinePage, found, err := b.findSubBucket([]byte("key"))
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	if inlinePage != nil {
		if err := walkInlineLeaf(inlinePage, fn); err != nil {
			return true, err
		}
		return true, nil
	}
	ancestors := make(map[uint64]struct{})
	if err := b.walkPage(subRoot, 0, ancestors, fn); err != nil {
		return true, err
	}
	return true, nil
}

func walkInlineLeaf(buf []byte, fn func(k, v []byte) error) error {
	if len(buf) < pageHeaderSize {
		return fmt.Errorf("inline leaf page truncated (%d bytes)", len(buf))
	}
	flags := binary.LittleEndian.Uint16(buf[8:10])
	count := binary.LittleEndian.Uint16(buf[10:12])
	if flags != flagLeaf {
		return fmt.Errorf("inline bucket root has non-leaf flags 0x%x", flags)
	}
	for i := 0; i < int(count); i++ {
		k, v, eFlags, err := leafElementAt(buf, i)
		if err != nil {
			return fmt.Errorf("inline leaf elem %d: %w", i, err)
		}
		if eFlags&leafFlagBucket != 0 {
			continue
		}
		if err := fn(k, v); err != nil {
			return err
		}
	}
	return nil
}

func (b *boltReader) walkPage(pgid uint64, depth int, ancestors map[uint64]struct{}, fn func(k, v []byte) error) error {
	if depth > maxTreeDepth {
		return fmt.Errorf("B+tree depth exceeded %d", maxTreeDepth)
	}
	if _, seen := ancestors[pgid]; seen {
		return fmt.Errorf("cycle detected at page %d", pgid)
	}
	if b.pagesVisited >= maxPagesVisited {
		return fmt.Errorf("visited page limit (%d) exceeded", maxPagesVisited)
	}
	b.pagesVisited++
	ancestors[pgid] = struct{}{}
	defer delete(ancestors, pgid)

	buf, flags, count, err := b.readPage(pgid)
	if err != nil {
		return err
	}

	switch flags {
	case flagLeaf:
		for i := 0; i < int(count); i++ {
			k, v, eFlags, err := leafElementAt(buf, i)
			if err != nil {
				return fmt.Errorf("leaf page %d elem %d: %w", pgid, i, err)
			}
			if eFlags&leafFlagBucket != 0 {
				continue
			}
			if err := fn(k, v); err != nil {
				return err
			}
		}
		return nil

	case flagBranch:
		// Extract child pgids before recursing so the branch buffer can be released promptly.
		children := make([]uint64, 0, int(count))
		for i := 0; i < int(count); i++ {
			_, childPgid, err := branchElementAt(buf, i)
			if err != nil {
				return fmt.Errorf("branch page %d elem %d: %w", pgid, i, err)
			}
			children = append(children, childPgid)
		}
		buf = nil // allow GC while recursing into subtree
		for _, childPgid := range children {
			if err := b.walkPage(childPgid, depth+1, ancestors, fn); err != nil {
				return err
			}
		}
		return nil

	default:
		return fmt.Errorf("unexpected page flags 0x%x on page %d", flags, pgid)
	}
}

func branchElementAt(buf []byte, idx int) (key []byte, pgid uint64, err error) {
	elemOff := uint64(pageHeaderSize) + uint64(idx)*uint64(branchElemSize)
	bufLen := uint64(len(buf))
	if elemOff+branchElemSize > bufLen {
		return nil, 0, fmt.Errorf("branch element %d header out of bounds", idx)
	}
	pos := uint64(binary.LittleEndian.Uint32(buf[elemOff : elemOff+4]))
	ksize := uint64(binary.LittleEndian.Uint32(buf[elemOff+4 : elemOff+8]))
	pgid = binary.LittleEndian.Uint64(buf[elemOff+8 : elemOff+16])
	// bbolt branchPageElement.pos is relative to the element header address.
	if pos > bufLen-elemOff || ksize > bufLen-elemOff-pos {
		return nil, 0, fmt.Errorf("branch element %d key out of bounds", idx)
	}
	kStart := elemOff + pos
	return buf[kStart : kStart+ksize], pgid, nil
}

func leafElementAt(buf []byte, idx int) (key, val []byte, flags uint32, err error) {
	elemOff := uint64(pageHeaderSize) + uint64(idx)*uint64(leafElemSize)
	bufLen := uint64(len(buf))
	if elemOff+leafElemSize > bufLen {
		return nil, nil, 0, fmt.Errorf("leaf element %d header out of bounds", idx)
	}
	flags = binary.LittleEndian.Uint32(buf[elemOff : elemOff+4])
	pos := uint64(binary.LittleEndian.Uint32(buf[elemOff+4 : elemOff+8]))
	ksize := uint64(binary.LittleEndian.Uint32(buf[elemOff+8 : elemOff+12]))
	vsize := uint64(binary.LittleEndian.Uint32(buf[elemOff+12 : elemOff+16]))
	// bbolt leafPageElement.pos is relative to the element header address.
	if pos > bufLen-elemOff || ksize > bufLen-elemOff-pos || vsize > bufLen-elemOff-pos-ksize {
		return nil, nil, 0, fmt.Errorf("leaf element %d key/value out of bounds", idx)
	}
	kStart := elemOff + pos
	vStart := kStart + ksize
	return buf[kStart : kStart+ksize], buf[vStart : vStart+vsize], flags, nil
}
