package snapshotfs

import (
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
)

const (
	peEvaluatorName     = "evproof-snapshotfs-pe/v1"
	maxPEFileBytes      = 128 << 20 // 128 MiB cap
	maxRsrcSectionBytes = 8 << 20   // 8 MiB .rsrc read cap to prevent OOM
	maxRsrcEntries      = 1024
	rtVersionID         = 16
	vsFixedFileInfoSig  = 0xFEEF04BD
)

// ObservePEMeta parses a Windows PE (.dll/.exe/.sys) binary strictly read-only without
// returning raw binary bytes: computes streaming SHA-256, extracts COFF header metadata,
// and parses RT_VERSION (VS_FIXEDFILEINFO + StringFileInfo) from .rsrc, recording a
// proven_present EvidenceAtom in w.
func ObservePEMeta(w ledger.Writer, sfs SnapshotFS, virtualPath string) (ir.EvidenceAtom, error) {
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
	resolvedPath := cleanPath
	if resolver, ok := sfs.(PathResolverFS); ok {
		rp, rerr := resolver.ResolvePath(cleanPath)
		if rerr != nil {
			return ir.EvidenceAtom{}, rerr
		}
		resolvedPath = rp
	}

	var (
		ra     io.ReaderAt
		size   int64
		closer io.Closer
	)
	if rafs, ok := sfs.(ReaderAtFS); ok {
		r, sz, c, err := rafs.OpenReadOnlyAt(cleanPath)
		if err != nil {
			return ir.EvidenceAtom{}, err
		}
		if sz > maxPEFileBytes {
			_ = c.Close()
			return ir.EvidenceAtom{}, fmt.Errorf("PE file %q exceeds max size (%d bytes)", cleanPath, maxPEFileBytes)
		}
		ra = r
		size = sz
		closer = c
	} else {
		data, _, err := sfs.ReadFile(cleanPath)
		if err != nil {
			return ir.EvidenceAtom{}, err
		}
		ra = bytes.NewReader(data)
		size = int64(len(data))
	}
	if closer != nil {
		defer closer.Close()
	}

	peFile, err := pe.NewFile(ra)
	if err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("invalid PE file %q: %w", cleanPath, err)
	}
	defer peFile.Close()

	// Stream-compute exact PE file SHA-256.
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(ra, 0, size)); err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("hash PE file %q: %w", cleanPath, err)
	}
	shaHex := hex.EncodeToString(h.Sum(nil))

	machine := peMachineName(peFile.FileHeader.Machine)
	_, is64 := peFile.OptionalHeader.(*pe.OptionalHeader64)
	tsUTC := time.Unix(int64(peFile.FileHeader.TimeDateStamp), 0).UTC().Format(time.RFC3339)

	verInfo, hasVer := extractPEVersionInfo(peFile)

	facts := []ir.Fact{
		{Key: "pe.valid", Value: true, Polarity: ir.TruthTrue},
		{Key: "pe.path", Value: cleanPath, Polarity: ir.TruthTrue},
		{Key: "pe.resolved_path", Value: resolvedPath, Polarity: ir.TruthTrue},
		{Key: "pe.sha256", Value: shaHex, Polarity: ir.TruthTrue},
		{Key: "pe.size", Value: size, Polarity: ir.TruthTrue},
		{Key: "pe.machine", Value: machine, Polarity: ir.TruthTrue},
		{Key: "pe.is_64bit", Value: is64, Polarity: ir.TruthTrue},
		{Key: "pe.timestamp_utc", Value: tsUTC, Polarity: ir.TruthTrue},
	}

	var gaps []ir.CoverageGap
	if hasVer {
		if verInfo.fileVersion != "" {
			facts = append(facts, ir.Fact{Key: "pe.file_version", Value: verInfo.fileVersion, Polarity: ir.TruthTrue})
		}
		if verInfo.productVersion != "" {
			facts = append(facts, ir.Fact{Key: "pe.product_version", Value: verInfo.productVersion, Polarity: ir.TruthTrue})
		}
		if len(verInfo.strings) > 0 {
			strMap := make(map[string]any, len(verInfo.strings))
			for k, v := range verInfo.strings {
				strMap[k] = v
			}
			facts = append(facts, ir.Fact{Key: "pe.string_info", Value: strMap, Polarity: ir.TruthTrue})
		}
	} else {
		gaps = append(gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-pe-no-version-%s", sanitizeIDTokenForScope(cleanPath)),
			Code:        "PE_VERSION_RESOURCE_MISSING",
			Scope:       cleanPath,
			Reason:      "PE binary contains no parseable RT_VERSION resource",
			AffectsKeys: []string{"pe.file_version", "pe.product_version"},
			Blocking:    false,
		})
	}

	atom := ir.EvidenceAtom{
		Plane:    sfs.Plane(),
		Strength: ir.StrengthProvenPresent,
		Subject: ir.Subject{
			TargetID:  sfs.RootID(),
			Component: "pe-binary",
		},
		Provenance: ir.Provenance{
			Path:          cleanPath,
			ContentSHA256: shaHex,
			Evaluator:     peEvaluatorName,
		},
		Facts:        facts,
		CoverageGaps: gaps,
	}
	return w.Append(atom)
}

func peMachineName(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_I386:
		return "x86"
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "amd64"
	case pe.IMAGE_FILE_MACHINE_ARM:
		return "arm"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	default:
		return fmt.Sprintf("0x%04x", m)
	}
}

type peVersionInfo struct {
	fileVersion    string
	productVersion string
	strings        map[string]string
}

func extractPEVersionInfo(f *pe.File) (peVersionInfo, bool) {
	var rsrcSec *pe.Section
	var rsrcRVA uint32

	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) > pe.IMAGE_DIRECTORY_ENTRY_RESOURCE {
			rsrcRVA = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress
		}
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) > pe.IMAGE_DIRECTORY_ENTRY_RESOURCE {
			rsrcRVA = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress
		}
	}

	for _, sec := range f.Sections {
		secStart := uint64(sec.VirtualAddress)
		secEnd := secStart + uint64(sec.VirtualSize)
		if rsrcRVA != 0 && uint64(rsrcRVA) >= secStart && uint64(rsrcRVA) < secEnd {
			rsrcSec = sec
			break
		}
		if sec.Name == ".rsrc" {
			rsrcSec = sec
		}
	}
	if rsrcSec == nil {
		return peVersionInfo{}, false
	}

	readSize := int64(rsrcSec.Size)
	if readSize == 0 || readSize > maxRsrcSectionBytes {
		return peVersionInfo{}, false
	}
	rsrcData, err := io.ReadAll(io.LimitReader(rsrcSec.Open(), maxRsrcSectionBytes))
	if err != nil || len(rsrcData) < 16 {
		return peVersionInfo{}, false
	}

	rootOff := uint32(0)
	if rsrcRVA >= rsrcSec.VirtualAddress && rsrcRVA-rsrcSec.VirtualAddress < uint32(len(rsrcData)) {
		rootOff = rsrcRVA - rsrcSec.VirtualAddress
	}

	payload, ok := findRTVersionPayload(rsrcData, rootOff, rsrcSec.VirtualAddress)
	if !ok {
		return peVersionInfo{}, false
	}
	return parseVSVersionInfo(payload)
}

func findRTVersionPayload(rsrc []byte, rootOff, secVA uint32) ([]byte, bool) {
	// Level 1: Resource Type directory -> look for ID == RT_VERSION (16).
	typeEntries, ok := readRsrcDirEntries(rsrc, rootOff)
	if !ok {
		return nil, false
	}
	for _, te := range typeEntries {
		if te.nameOrID != rtVersionID || !te.isSubdir {
			continue
		}
		nameDirOff := uint64(rootOff) + uint64(te.offset)
		if nameDirOff > uint64(len(rsrc)) {
			continue
		}
		// Level 2: Name/ID directory -> take first subdir.
		nameEntries, ok := readRsrcDirEntries(rsrc, uint32(nameDirOff))
		if !ok {
			continue
		}
		for _, ne := range nameEntries {
			if !ne.isSubdir {
				continue
			}
			langDirOff := uint64(rootOff) + uint64(ne.offset)
			if langDirOff > uint64(len(rsrc)) {
				continue
			}
			// Level 3: Language directory -> take first data entry.
			langEntries, ok := readRsrcDirEntries(rsrc, uint32(langDirOff))
			if !ok {
				continue
			}
			for _, le := range langEntries {
				if le.isSubdir {
					continue
				}
				entryOff := uint64(rootOff) + uint64(le.offset)
				if entryOff+16 > uint64(len(rsrc)) {
					continue
				}
				dataRVA := binary.LittleEndian.Uint32(rsrc[entryOff : entryOff+4])
				dataSize := binary.LittleEndian.Uint32(rsrc[entryOff+4 : entryOff+8])
				if dataRVA < secVA || dataSize == 0 {
					continue
				}
				secOff := uint64(dataRVA - secVA)
				if secOff+uint64(dataSize) > uint64(len(rsrc)) {
					continue
				}
				return rsrc[secOff : secOff+uint64(dataSize)], true
			}
		}
	}
	return nil, false
}

type rsrcDirEntry struct {
	nameOrID uint32
	isSubdir bool
	offset   uint32
}

func readRsrcDirEntries(rsrc []byte, dirOff uint32) ([]rsrcDirEntry, bool) {
	if uint64(dirOff)+16 > uint64(len(rsrc)) {
		return nil, false
	}
	numNamed := int(binary.LittleEndian.Uint16(rsrc[dirOff+12 : dirOff+14]))
	numID := int(binary.LittleEndian.Uint16(rsrc[dirOff+14 : dirOff+16]))
	total := numNamed + numID
	if total <= 0 || total > maxRsrcEntries {
		return nil, false
	}
	entriesOff := uint64(dirOff) + 16
	if entriesOff+uint64(total)*8 > uint64(len(rsrc)) {
		return nil, false
	}
	out := make([]rsrcDirEntry, 0, total)
	for i := 0; i < total; i++ {
		off := entriesOff + uint64(i)*8
		nameOrID := binary.LittleEndian.Uint32(rsrc[off : off+4])
		offToData := binary.LittleEndian.Uint32(rsrc[off+4 : off+8])
		out = append(out, rsrcDirEntry{
			nameOrID: nameOrID,
			isSubdir: (offToData & 0x80000000) != 0,
			offset:   offToData & 0x7FFFFFFF,
		})
	}
	return out, true
}

func parseVSVersionInfo(data []byte) (peVersionInfo, bool) {
	if len(data) < 6 {
		return peVersionInfo{}, false
	}
	totalLen := int(binary.LittleEndian.Uint16(data[0:2]))
	valLen := int(binary.LittleEndian.Uint16(data[2:4])) // bytes for VS_VERSIONINFO
	if totalLen < 6 || totalLen > len(data) {
		totalLen = len(data)
	}
	key, pos, ok := readUTF16Z(data, 6, totalLen)
	if !ok || key != "VS_VERSION_INFO" {
		return peVersionInfo{}, false
	}
	pos = align4(pos)

	res := peVersionInfo{strings: make(map[string]string)}
	if valLen >= 52 && pos+valLen <= totalLen {
		sig := binary.LittleEndian.Uint32(data[pos : pos+4])
		if sig == vsFixedFileInfoSig {
			fvMS := binary.LittleEndian.Uint32(data[pos+8 : pos+12])
			fvLS := binary.LittleEndian.Uint32(data[pos+12 : pos+16])
			pvMS := binary.LittleEndian.Uint32(data[pos+16 : pos+20])
			pvLS := binary.LittleEndian.Uint32(data[pos+20 : pos+24])
			res.fileVersion = fmt.Sprintf("%d.%d.%d.%d", fvMS>>16, fvMS&0xffff, fvLS>>16, fvLS&0xffff)
			res.productVersion = fmt.Sprintf("%d.%d.%d.%d", pvMS>>16, pvMS&0xffff, pvLS>>16, pvLS&0xffff)
		}
	}
	if valLen > 0 && pos+valLen <= totalLen {
		pos += valLen
	}
	pos = align4(pos)

	// Walk child blocks (looking for StringFileInfo).
	for pos+6 <= totalLen {
		childLen := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
		if childLen < 6 || pos+childLen > totalLen {
			break
		}
		childEnd := pos + childLen
		ckey, cpos, ok := readUTF16Z(data, pos+6, childEnd)
		if ok && ckey == "StringFileInfo" {
			parseStringFileInfo(data, align4(cpos), childEnd, res.strings)
		}
		next := align4(childEnd)
		if next <= pos {
			break
		}
		pos = next
	}

	if res.fileVersion == "" {
		res.fileVersion = res.strings["FileVersion"]
	}
	if res.productVersion == "" {
		res.productVersion = res.strings["ProductVersion"]
	}
	return res, res.fileVersion != "" || res.productVersion != "" || len(res.strings) > 0
}

func parseStringFileInfo(data []byte, pos, end int, dst map[string]string) {
	wanted := map[string]bool{
		"FileVersion":      true,
		"ProductVersion":   true,
		"CompanyName":      true,
		"ProductName":      true,
		"OriginalFilename": true,
		"FileDescription":  true,
		"InternalName":     true,
	}
	// Walk StringTable children.
	for pos+6 <= end {
		tblLen := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
		if tblLen < 6 || pos+tblLen > end {
			break
		}
		tblEnd := pos + tblLen
		_, tpos, ok := readUTF16Z(data, pos+6, tblEnd)
		if ok {
			spos := align4(tpos)
			// Walk String entries inside StringTable.
			for spos+6 <= tblEnd {
				strLen := int(binary.LittleEndian.Uint16(data[spos : spos+2]))
				strValUnits := int(binary.LittleEndian.Uint16(data[spos+2 : spos+4])) // UTF-16 code units!
				if strLen < 6 || spos+strLen > tblEnd {
					break
				}
				strEnd := spos + strLen
				skey, vpos, ok := readUTF16Z(data, spos+6, strEnd)
				if ok && wanted[skey] {
					vpos = align4(vpos)
					valBytes := strValUnits * 2
					if valBytes > 0 && vpos+valBytes <= strEnd {
						if val, vok := decodeUTF16(data[vpos : vpos+valBytes]); vok {
							val = strings.TrimRight(val, "\x00 ")
							if val != "" {
								dst[skey] = val
							}
						}
					}
				}
				next := align4(strEnd)
				if next <= spos {
					break
				}
				spos = next
			}
		}
		next := align4(tblEnd)
		if next <= pos {
			break
		}
		pos = next
	}
}

func align4(n int) int {
	return (n + 3) &^ 3
}

func readUTF16Z(data []byte, start, limit int) (string, int, bool) {
	var u16 []uint16
	pos := start
	for pos+2 <= limit {
		ch := binary.LittleEndian.Uint16(data[pos : pos+2])
		pos += 2
		if ch == 0 {
			return string(utf16.Decode(u16)), pos, true
		}
		u16 = append(u16, ch)
		if len(u16) > 512 {
			return "", pos, false
		}
	}
	return "", pos, false
}

func decodeUTF16(b []byte) (string, bool) {
	if len(b)%2 != 0 {
		return "", false
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16)), true
}
