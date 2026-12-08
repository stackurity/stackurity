package apps

// Metabase runs as one uberjar, metabase.jar: the official images
// (metabase/metabase, metabase/metabase-enterprise) put it at
// /app/metabase.jar, and host installs anywhere (/opt/metabase/metabase.jar
// in Metabase's guide). Its release is the tag in version.properties at the
// root of the jar ("tag=v0.63.5" for the open-source edition, "tag=v1.62.8"
// for Enterprise, beside hash= and date=; checked in the 0.63.5 and
// Enterprise 1.62.8 jars from downloads.metabase.com). Discovery takes any
// directory holding a regular file metabase.jar. It is reported as
// pkg:generic/metabase and matched against NVD's records for
// metabase:metabase (internal/javaapps).
//
// The jar is read as data and never run. It holds about 300,000 entries
// (296,177 in 0.63.5, 305,817 in Enterprise 1.62.8), more than
// archive/zip should hold in memory for one properties file, so its
// central directory is streamed (zipRootEntry) and only version.properties
// is decompressed, bounded like the other archive reads.

import (
	"bufio"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"path"
	"regexp"

	"github.com/stackurity/stackurity/internal/model"
)

const (
	metabaseProduct     = "metabase"
	metabaseLabel       = "Metabase"
	metabaseJar         = "metabase.jar"
	metabaseVersionFile = "version.properties"
	// MetabaseScope starts the coverage scope (followed by the jar) of a
	// Metabase jar whose release is not known.
	MetabaseScope = "metabase:"
)

// maxMetabaseEntries bounds the central directory entries read from
// metabase.jar (about 300,000 in a 2026 release). Tests lower it.
var maxMetabaseEntries = 2_000_000

// metabaseTag is the release tag Metabase's build writes: v0.63.5,
// v1.62.8, v0.46.6.1. Pre-releases (v0.64.0-RC1) and local builds are not
// releases.
var metabaseTag = regexp.MustCompile(`^v?(\d+\.\d+\.\d+(?:\.\d+)?)$`)

// parseMetabaseVersion reads the release from version.properties' tag.
func parseMetabaseVersion(data []byte) (string, error) {
	tag, ok := propertyValue(data, "tag")
	if !ok {
		return "", errors.New("no tag")
	}
	m := metabaseTag.FindStringSubmatch(tag)
	if m == nil {
		return "", fmt.Errorf("the tag %q is not a release", clip(tag))
	}
	return m[1], nil
}

// metabaseHome reports whether host directory dir holds Metabase's jar.
func (s *Scanner) metabaseHome(dir string) bool {
	return s.marker(dir, []string{metabaseJar}) != ""
}

// metabase reads the release of the Metabase jar in host directory dir, if
// there is one. A jar whose release cannot be read gets a failed coverage
// item, never a release.
func (s *Scanner) metabase(dir string, den *denied) ([]model.Observation, []model.CoverageItem) {
	if !s.metabaseHome(dir) {
		return nil, nil
	}
	jar := path.Join(dir, metabaseJar)
	if s.Owned != nil && s.Owned(jar) {
		return nil, nil
	}
	fail := func(why string) ([]model.Observation, []model.CoverageItem) {
		return nil, []model.CoverageItem{{Scope: clipScope(MetabaseScope + jar), Status: "failed",
			Reason: clipScope(fmt.Sprintf("the Metabase release in %s is not known: %s", jar, why))}}
	}
	f, err := openRegular(s.path(jar))
	if den.note(jar, err) {
		return nil, nil // reported with the other unreadable files
	}
	if err != nil {
		return fail(err.Error())
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fail(err.Error())
	}
	data, err := zipRootEntry(f, fi.Size(), metabaseVersionFile, maxMetabaseEntries, maxPropertiesSize)
	if err != nil {
		return fail(metabaseVersionFile + " not read: " + err.Error())
	}
	v, err := parseMetabaseVersion(data)
	if err != nil {
		return fail(metabaseVersionFile + ": " + err.Error())
	}
	return []model.Observation{javaAppObservation(metabaseProduct, metabaseLabel, v, jar, metabaseVersionFile)}, nil
}

const (
	zipEOCDSig       = 0x06054b50
	zip64LocatorSig  = 0x07064b50
	zip64EOCDSig     = 0x06064b50
	zipDirHeaderSig  = 0x02014b50
	zipFileHeaderSig = 0x04034b50
	zipEOCDLen       = 22
	zipDirHeaderLen  = 46
	zipFileHeaderLen = 30
)

// zipRootEntry reads the entry called name from the archive r of size
// bytes without loading its central directory: the directory is streamed
// and only the entry asked for is decompressed. It refuses an archive with
// more than maxEntries entries and an entry that decompresses to more than
// limit bytes, whatever the archive claims, and checks the entry's CRC.
func zipRootEntry(r io.ReaderAt, size int64, name string, maxEntries int, limit int64) ([]byte, error) {
	errFormat := errors.New("not a readable zip archive")
	// The end of central directory record, at most 64 KiB of comment from
	// the end.
	tail := min(size, zipEOCDLen+0xffff)
	if tail < zipEOCDLen {
		return nil, errFormat
	}
	buf := make([]byte, tail)
	if _, err := r.ReadAt(buf, size-tail); err != nil && err != io.EOF {
		return nil, err
	}
	at := -1
	for i := len(buf) - zipEOCDLen; i >= 0; i-- {
		if binary.LittleEndian.Uint32(buf[i:]) == zipEOCDSig && i+zipEOCDLen+int(binary.LittleEndian.Uint16(buf[i+20:])) <= len(buf) {
			at = i
			break
		}
	}
	if at < 0 {
		return nil, errFormat
	}
	eocd := buf[at:]
	eocdOff := size - tail + int64(at)
	records := uint64(binary.LittleEndian.Uint16(eocd[10:]))
	dirSize := uint64(binary.LittleEndian.Uint32(eocd[12:]))
	dirOff := uint64(binary.LittleEndian.Uint32(eocd[16:]))
	if records == 0xffff || dirSize == 0xffffffff || dirOff == 0xffffffff {
		// Zip64: Java writes it for more than 65,534 entries.
		var loc [20]byte
		if eocdOff < int64(len(loc)) {
			return nil, errFormat
		}
		if _, err := r.ReadAt(loc[:], eocdOff-int64(len(loc))); err != nil || binary.LittleEndian.Uint32(loc[:]) != zip64LocatorSig {
			return nil, errFormat
		}
		off := binary.LittleEndian.Uint64(loc[8:])
		var rec [56]byte
		if size < int64(len(rec)) || off > uint64(size-int64(len(rec))) {
			return nil, errFormat
		}
		if _, err := r.ReadAt(rec[:], int64(off)); err != nil || binary.LittleEndian.Uint32(rec[:]) != zip64EOCDSig {
			return nil, errFormat
		}
		records = binary.LittleEndian.Uint64(rec[32:])
		dirSize = binary.LittleEndian.Uint64(rec[40:])
		dirOff = binary.LittleEndian.Uint64(rec[48:])
	}
	if records > uint64(maxEntries) {
		return nil, fmt.Errorf("more than %d entries", maxEntries)
	}
	if dirOff > uint64(size) || dirSize > uint64(size)-dirOff {
		return nil, errFormat
	}
	dir := bufio.NewReaderSize(io.NewSectionReader(r, int64(dirOff), int64(dirSize)), 64<<10)
	var hdr [zipDirHeaderLen]byte
	nameBuf := make([]byte, 0xffff)
	for i := uint64(0); i < records; i++ {
		if _, err := io.ReadFull(dir, hdr[:]); err != nil || binary.LittleEndian.Uint32(hdr[:]) != zipDirHeaderSig {
			return nil, errFormat
		}
		nameLen := int(binary.LittleEndian.Uint16(hdr[28:]))
		extraLen := int(binary.LittleEndian.Uint16(hdr[30:]))
		commentLen := int(binary.LittleEndian.Uint16(hdr[32:]))
		if _, err := io.ReadFull(dir, nameBuf[:nameLen]); err != nil {
			return nil, errFormat
		}
		if string(nameBuf[:nameLen]) != name {
			if _, err := dir.Discard(extraLen + commentLen); err != nil {
				return nil, errFormat
			}
			continue
		}
		extra := make([]byte, extraLen)
		if _, err := io.ReadFull(dir, extra); err != nil {
			return nil, errFormat
		}
		return zipReadEntry(r, size, hdr[:], extra, name, limit)
	}
	return nil, fmt.Errorf("no %s", name)
}

// zipReadEntry decompresses the entry whose central directory header is
// hdr (with its extra field), refusing more than limit bytes.
func zipReadEntry(r io.ReaderAt, size int64, hdr, extra []byte, name string, limit int64) ([]byte, error) {
	errFormat := errors.New("not a readable zip archive")
	method := binary.LittleEndian.Uint16(hdr[10:])
	crc := binary.LittleEndian.Uint32(hdr[16:])
	csize := uint64(binary.LittleEndian.Uint32(hdr[20:]))
	usize := uint64(binary.LittleEndian.Uint32(hdr[24:]))
	off := uint64(binary.LittleEndian.Uint32(hdr[42:]))
	// Zip64 sizes and offset, in that order, for the fields set to all ones.
	for len(extra) >= 4 {
		id, n := binary.LittleEndian.Uint16(extra), int(binary.LittleEndian.Uint16(extra[2:]))
		if 4+n > len(extra) {
			break
		}
		if id == 0x0001 {
			f := extra[4 : 4+n]
			for _, p := range []*uint64{&usize, &csize, &off} {
				if *p != 0xffffffff {
					continue
				}
				if len(f) < 8 {
					return nil, errFormat
				}
				*p, f = binary.LittleEndian.Uint64(f), f[8:]
			}
		}
		extra = extra[4+n:]
	}
	if usize > uint64(limit) {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, limit)
	}
	var local [zipFileHeaderLen]byte
	if size < zipFileHeaderLen || off > uint64(size-zipFileHeaderLen) {
		return nil, errFormat
	}
	if _, err := r.ReadAt(local[:], int64(off)); err != nil || binary.LittleEndian.Uint32(local[:]) != zipFileHeaderSig {
		return nil, errFormat
	}
	start := off + zipFileHeaderLen + uint64(binary.LittleEndian.Uint16(local[26:])) + uint64(binary.LittleEndian.Uint16(local[28:]))
	if start > uint64(size) || csize > uint64(size)-start {
		return nil, errFormat
	}
	var rd io.Reader = io.NewSectionReader(r, int64(start), int64(csize))
	switch method {
	case 0: // stored
	case 8: // deflated
		fr := flate.NewReader(rd)
		defer fr.Close()
		rd = fr
	default:
		return nil, fmt.Errorf("%s uses compression method %d", name, method)
	}
	data, err := io.ReadAll(io.LimitReader(rd, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %v", name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s decompresses to more than %d bytes", name, limit)
	}
	if crc32.ChecksumIEEE(data) != crc {
		return nil, fmt.Errorf("%s fails its checksum", name)
	}
	return data, nil
}
