package scanner

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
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
func scanArchiveMembers(virtPath string, data []byte, cfg *config.Config, pkgDB pkgdb.PackageDB) []*HeuristicMatch {
	kind := archiveKind(data)
	if kind == "" || len(data) > maxArchiveScanSize {
		return nil
	}

	var matches []*HeuristicMatch
	addMember := func(member string, memberData []byte) {
		if len(matches) >= maxArchiveEntries {
			return
		}
		memberHits := CheckAllSuspiciousScriptContent(virtPath+archiveMemberPrefix+member, memberData, pkgDB, cfg)
		for _, m := range memberHits {
			if m == nil {
				continue
			}
			wrapped := &HeuristicMatch{
				Name:     m.Name,
				Reason:   fmt.Sprintf("Archive member %q: %s", member, m.Reason),
				Score:    m.Score,
				Severity: m.Severity,
			}
			matches = append(matches, wrapped)
		}
	}

	switch kind {
	case "zip":
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil
		}
		total := int64(0)
		for i, zf := range zr.File {
			if i >= maxArchiveEntries || total >= maxArchiveTotal {
				break
			}
			if zf.FileInfo().IsDir() || strings.HasSuffix(zf.Name, "/") {
				continue
			}
			if zf.UncompressedSize64 > maxArchiveMember {
				continue
			}
			rc, err := zf.Open()
			if err != nil {
				continue
			}
			memberData, err := io.ReadAll(io.LimitReader(rc, maxArchiveMember+1))
			_ = rc.Close()
			if err != nil || len(memberData) == 0 || int64(len(memberData)) > maxArchiveMember {
				continue
			}
			total += int64(len(memberData))
			addMember(path.Clean(zf.Name), memberData)
		}

	case "tar", "targz":
		var tr *tar.Reader
		if kind == "targz" {
			gz, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				return nil
			}
			defer gz.Close()
			tr = tar.NewReader(io.LimitReader(gz, maxArchiveTotal))
		} else {
			tr = tar.NewReader(bytes.NewReader(data))
		}
		total := int64(0)
		for i := 0; ; i++ {
			if i >= maxArchiveEntries || total >= maxArchiveTotal {
				break
			}
			hdr, err := tr.Next()
			if err != nil {
				break // EOF or corrupt archive: stop quietly
			}
			if hdr.Typeflag != tar.TypeReg || hdr.Size > maxArchiveMember {
				continue
			}
			memberData, err := io.ReadAll(io.LimitReader(tr, maxArchiveMember+1))
			if err != nil || len(memberData) == 0 || int64(len(memberData)) > maxArchiveMember {
				continue
			}
			total += int64(len(memberData))
			addMember(path.Clean(hdr.Name), memberData)
		}
	}

	return matches
}

// ScanArchiveMembersForTest exposes the archive member scanner to the
// external test package; production code uses scanArchiveMembers directly.
func ScanArchiveMembersForTest(virtPath string, data []byte, cfg *config.Config, pkgDB pkgdb.PackageDB) []*HeuristicMatch {
	return scanArchiveMembers(virtPath, data, cfg, pkgDB)
}
