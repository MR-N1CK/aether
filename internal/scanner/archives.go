package scanner

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"aether/internal/config"
	"aether/internal/pkgdb"
)

// Archive member scanning: compressed payloads are a classic evasion channel
// (droppers ship scripts inside zip/jar/tar balls that exact-hash and
// content heuristics never see). Members are extracted in-memory with hard
// decompression-bomb caps and re-run through the script heuristics.

const (
	maxArchiveScanSize  = 16 << 20 // 16 MiB archive input cap
	maxArchiveEntries   = 512      // member count cap
	maxArchiveMember    = 8 << 20  // 8 MiB per-member cap
	maxArchiveTotal     = 64 << 20 // 64 MiB total decompressed cap
	archiveMemberPrefix = "!"
)

// archiveKind identifies an archive by magic bytes, not extension — evasion
// routinely renames payloads to .txt. "" means not an archive we understand.
func archiveKind(data []byte) string {
	switch {
	case len(data) >= 4 && string(data[:4]) == "PK\x03\x04":
		return "zip" // covers .zip, .jar, .war, .apk (uncompressed-zip variants)
	case len(data) >= 262 && string(data[257:262]) == "ustar":
		return "tar"
	case len(data) >= 2 && data[0] == 0x1F && data[1] == 0x8B:
		return "targz"
	}
	return ""
}

// scanArchiveMembers runs script heuristics over each bounded archive member.
// Findings keep their original rule names (consolidation keys on them) with
// the member path embedded in the reason for analyst attribution.
func scanArchiveMembers(ctx context.Context, budget *MemoryBudget, virtPath string, data []byte, cfg *config.Config, pkgDB pkgdb.PackageDB) ([]*HeuristicMatch, error) {
	kind := archiveKind(data)
	if kind == "" {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(data) > maxArchiveScanSize {
		return nil, fmt.Errorf("archive exceeds %d-byte compressed input limit", maxArchiveScanSize)
	}
	maxMember := int64(maxArchiveMember)
	if cfg != nil && cfg.Scan.MaxFileSize > 0 && cfg.Scan.MaxFileSize < maxMember {
		maxMember = cfg.Scan.MaxFileSize
	}
	var matches []*HeuristicMatch
	var inspectionErr error
	gap := func(err error) {
		if inspectionErr == nil {
			inspectionErr = err
		}
	}
	readMember := func(reader io.Reader, name string, size int64, requireEOF bool) error {
		if size < 0 || size > maxMember {
			return fmt.Errorf("archive member exceeds %d-byte limit", maxMember)
		}
		buf, capacity, err := budget.TryAcquire(ctx, size)
		if err != nil {
			return err
		}
		defer budget.Release(buf, capacity)
		if _, err := io.ReadFull(contextArchiveReader{ctx, reader}, buf); err != nil {
			return fmt.Errorf("read archive member: %w", err)
		}
		if requireEOF {
			var extra [1]byte
			n, err := (contextArchiveReader{ctx, reader}).Read(extra[:])
			if n != 0 || err != io.EOF {
				return fmt.Errorf("archive member length or checksum invalid: %v", err)
			}
		}
		for _, match := range CheckAllSuspiciousScriptContent(virtPath+archiveMemberPrefix+path.Clean(name), buf, pkgDB, cfg) {
			if match == nil {
				continue
			}
			if len(matches) >= maxArchiveEntries {
				return fmt.Errorf("archive finding limit reached")
			}
			matches = append(matches, &HeuristicMatch{Name: match.Name, Reason: fmt.Sprintf("Archive member %q: %s", name, match.Reason), Score: match.Score, Severity: match.Severity})
		}
		return nil
	}
	switch kind {
	case "zip":
		// Validate the EOCD and its advertised directory length before zip.NewReader
		// can allocate a File for every entry in an attacker-controlled directory.
		count, err := boundedZIPEntryCount(data)
		if err != nil {
			return nil, err
		}
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, fmt.Errorf("parse ZIP: %w", err)
		}
		if len(zr.File) > maxArchiveEntries || len(zr.File) != count {
			return nil, fmt.Errorf("ZIP entry count inconsistent or above limit")
		}
		total := int64(0)
		for _, file := range zr.File {
			if err := ctx.Err(); err != nil {
				return matches, err
			}
			if file.FileInfo().IsDir() || strings.HasSuffix(file.Name, "/") {
				continue
			}
			if file.UncompressedSize64 > uint64(maxMember) {
				gap(fmt.Errorf("ZIP member exceeds %d-byte limit", maxMember))
				continue
			}
			size := int64(file.UncompressedSize64)
			if size > maxArchiveTotal-total {
				gap(fmt.Errorf("archive expanded-byte limit reached"))
				break
			}
			rc, err := file.Open()
			if err != nil {
				gap(fmt.Errorf("open ZIP member: %w", err))
				continue
			}
			err = readMember(rc, file.Name, size, true)
			closeErr := rc.Close()
			if err != nil {
				gap(err)
			}
			if closeErr != nil {
				gap(closeErr)
			}
			total += size
		}
	case "tar", "targz":
		var reader io.Reader = bytes.NewReader(data)
		if kind == "targz" {
			gz, err := gzip.NewReader(reader)
			if err != nil {
				return nil, fmt.Errorf("parse gzip: %w", err)
			}
			defer gz.Close()
			reader = gz
		}
		limited := &io.LimitedReader{R: contextArchiveReader{ctx, reader}, N: maxArchiveTotal + 1}
		tr := tar.NewReader(limited)
		total := int64(0)
		for i := 0; ; i++ {
			if err := ctx.Err(); err != nil {
				return matches, err
			}
			hdr, err := tr.Next()
			if err == io.EOF {
				if limited.N <= 0 {
					gap(fmt.Errorf("archive expanded-byte limit reached"))
				}
				break
			}
			if err != nil {
				gap(fmt.Errorf("parse tar: %w", err))
				break
			}
			if i >= maxArchiveEntries {
				gap(fmt.Errorf("archive entry limit reached"))
				break
			}
			if hdr.Size > maxMember {
				gap(fmt.Errorf("tar member exceeds %d-byte limit", maxMember))
				break
			}
			if hdr.Size > maxArchiveTotal-total {
				gap(fmt.Errorf("archive expanded-byte limit reached"))
				break
			}
			total += hdr.Size
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				continue
			}
			if err := readMember(tr, hdr.Name, hdr.Size, false); err != nil {
				gap(err)
				break
			}
		}
		if kind == "targz" && inspectionErr == nil {
			// Consume the trailer through the same bounded reader to validate
			// gzip's checksum; tar EOF by itself does not validate gzip.
			if _, err := io.Copy(io.Discard, limited); err != nil {
				gap(err)
			}
			if limited.N <= 0 {
				gap(fmt.Errorf("archive expanded-byte limit reached"))
			}
		}
	}
	return matches, inspectionErr
}

type contextArchiveReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextArchiveReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func boundedZIPEntryCount(data []byte) (int, error) {
	min := len(data) - 22 - 65535
	if min < 0 {
		min = 0
	}
	for i := len(data) - 22; i >= min; i-- {
		if binary.LittleEndian.Uint32(data[i:i+4]) != 0x06054b50 {
			continue
		}
		if i+22+int(binary.LittleEndian.Uint16(data[i+20:i+22])) != len(data) {
			continue
		}
		count := int(binary.LittleEndian.Uint16(data[i+10 : i+12]))
		directoryBytes := int(binary.LittleEndian.Uint32(data[i+12 : i+16]))
		// ZIP64 and split archives are outside this bounded static subset.
		if binary.LittleEndian.Uint32(data[i+4:i+8]) != 0 || count > maxArchiveEntries || directoryBytes > maxArchiveEntries*(46+3*65535) {
			return 0, errors.New("ZIP directory exceeds inspection limits or uses unsupported multi-volume metadata")
		}
		offset := uint64(binary.LittleEndian.Uint32(data[i+16 : i+20]))
		if offset+uint64(directoryBytes) > uint64(i) {
			return 0, errors.New("invalid ZIP directory boundary")
		}
		// Every central entry is at least 46 bytes. Scan the directory layout
		// before the standard parser allocates entries, including forged counts.
		actual := 0
		end := int(offset) + directoryBytes
		for pos := int(offset); pos < end; {
			if pos+46 > end || binary.LittleEndian.Uint32(data[pos:pos+4]) != 0x02014b50 {
				return 0, errors.New("invalid ZIP directory record")
			}
			actual++
			if actual > maxArchiveEntries {
				return 0, errors.New("ZIP directory entry limit reached")
			}
			length := 46 + int(binary.LittleEndian.Uint16(data[pos+28:pos+30])) + int(binary.LittleEndian.Uint16(data[pos+30:pos+32])) + int(binary.LittleEndian.Uint16(data[pos+32:pos+34]))
			pos += length
			if pos > end {
				return 0, errors.New("truncated ZIP directory record")
			}
		}
		if actual != count {
			return 0, errors.New("ZIP directory entry count mismatch")
		}
		return count, nil
	}
	return 0, errors.New("ZIP end-of-directory record missing")
}

// ScanArchiveMembersForTest exposes the archive member scanner to the
// external test package; production code uses scanArchiveMembers directly.
func ScanArchiveMembersForTest(virtPath string, data []byte, cfg *config.Config, pkgDB pkgdb.PackageDB) []*HeuristicMatch {
	budget := NewMemoryBudget(config.DefaultMemoryBudget)
	matches, _ := scanArchiveMembers(context.Background(), budget, virtPath, data, cfg, pkgDB)
	return matches
}
