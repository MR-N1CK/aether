package scanner

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"aether/internal/config"
	"aether/internal/events"
	"aether/internal/ioc"
	"aether/internal/report"
	"aether/internal/yara"

	tlsh "github.com/glaslos/tlsh"
)

// minTLSHBytes is the minimum input TLSH accepts for a meaningful hash.
const minTLSHBytes = 256

// inspectFile opens a file race-safely, computes/caches hashes per (dev, ino),
// evaluates heuristics, IOCs, and YARA rules from the in-memory buffer.
func (s *Scanner) inspectFile(ctx context.Context, path string, yScanner yara.Scanner, skippedSuppressed *atomic.Int64) (bool, error) {
	scanned, _, err := s.inspectFileWithOversize(ctx, path, yScanner, skippedSuppressed)
	return scanned, err
}

func (s *Scanner) inspectFileWithOversize(ctx context.Context, path string, yScanner yara.Scanner, skippedSuppressed *atomic.Int64) (bool, bool, error) {
	if isSwapFile(path) {
		return false, false, ErrNotRegularFile
	}

	hashOversizeMax := s.cfg.Scan.HashOversizeMax
	if hashOversizeMax <= 0 {
		hashOversizeMax = config.DefaultHashOversizeMax
	}
	if hashOversizeMax < s.cfg.Scan.MaxFileSize {
		hashOversizeMax = s.cfg.Scan.MaxFileSize
	}

	desc, err := OpenRegularReadOnly(path, hashOversizeMax)
	if err != nil {
		return false, false, err
	}
	defer desc.Close()

	cleanRoot := filepath.Clean(s.cfg.Scan.Root)
	isOffline := cleanRoot != "" && cleanRoot != "/"
	virtPath := path
	if isOffline {
		if rel, err := filepath.Rel(cleanRoot, path); err == nil {
			virtPath = "/" + strings.TrimPrefix(filepath.ToSlash(rel), "/")
		}
	}

	// Hardlink deduplication: cache & reuse hashing result per (dev, ino)
	inoKey := InodeKey{
		Dev: uint64(desc.Stat.Dev),
		Ino: uint64(desc.Stat.Ino),
	}

	hashRes, fileData, isHashedOversize, releasePooled, rErr := s.resolveFileHashAndData(ctx, desc, virtPath, inoKey, yScanner)
	if releasePooled != nil {
		// The pooled backing buffer stays charged until every consumer below
		// (hash IOC check, heuristics, decode, YARA) has finished reading fileData.
		defer releasePooled()
	}
	if rErr != nil {
		return false, false, rErr
	}

	// 1. Evaluate Hash IOC matches
	var hashMatch *ioc.MatchResult
	if m := s.iocEngine.CheckHash(hashRes.Hashes.SHA256); m != nil {
		hashMatch = m
	} else if m := s.iocEngine.CheckHash(hashRes.Hashes.SHA1); m != nil {
		hashMatch = m
	} else if m := s.iocEngine.CheckHash(hashRes.Hashes.MD5); m != nil {
		hashMatch = m
	}

	// 1b. TLSH fuzzy similarity against the operator baseline (catches
	// re-packed variants that exact-hash IOCs miss). Computed only when the
	// file bytes are already in memory: tlsh.Write is not MultiWriter-safe
	// (short writes) and its streaming state diverges from HashBytes, so
	// oversize stream-hashed files deliberately skip fuzzy hashing — they
	// are IOC-hash-only by design and stay within the memory budget.
	tlshHash := ""
	if len(fileData) >= minTLSHBytes {
		if t, tErr := tlsh.HashBytes(fileData); tErr == nil {
			tlshHash = t.String()
		}
	}
	var fuzzyMatch *ioc.MatchResult
	if tlshHash != "" {
		fuzzyMatch = s.iocEngine.CheckFuzzy(tlshHash)
	}

	// 2. Check for known benign path suppression
	mode := uint32(desc.Stat.Mode)
	uid := uint32(desc.Stat.Uid)
	isBenign, benignReason := s.iocEngine.IsKnownBenign(virtPath, uid, mode&0111 != 0)

	// 3. Evaluate Path/Filename IOC matches (run for EVERY path)
	pathMatch := s.iocEngine.CheckPath(virtPath)

	// 4. Evaluate Heuristics (run for EVERY path)
	hasOtherSignal := (hashMatch != nil) || (pathMatch != nil)
	base := filepath.Base(virtPath)
	isSUIDorSGID := (mode & (unix.S_ISUID | unix.S_ISGID)) != 0
	isHiddenAndExec := strings.HasPrefix(base, ".") && (mode&0111 != 0)

	// Suppression never applies if the file is SUID/SGID, hidden AND executable, or matched by a hash/path IOC
	canSuppress := isBenign && !isSUIDorSGID && !isHiddenAndExec && !hasOtherSignal

	var hELF *HeuristicMatch
	if !canSuppress && !isHashedOversize {
		hELF = CheckELFInTempOrDev(virtPath, hashRes.Header, mode, uid, hasOtherSignal, s.cfg)
	} else if canSuppress && !isHashedOversize {
		// Suppressed files are downgraded to INFO and recorded (counted in CoverageStats.Suppressed, listed with --verbose)
		if rawELF := CheckELFInTempOrDev(virtPath, hashRes.Header, mode, uid, false, s.cfg); rawELF != nil {
			if skippedSuppressed != nil {
				skippedSuppressed.Add(1)
			}
			suppressedFinding := report.NewFinding(
				"filesystem",
				report.SeverityInfo,
				virtPath,
				fmt.Sprintf("Suppressed benign ELF file (%s)", benignReason),
				"Benign_Suppressed_File",
			)
			suppressedFinding.Hashes["MD5"] = hashRes.Hashes.MD5
			suppressedFinding.Hashes["SHA1"] = hashRes.Hashes.SHA1
			suppressedFinding.Hashes["SHA256"] = hashRes.Hashes.SHA256
			suppressedFinding.Metadata["suppressed"] = true
			suppressedFinding.Metadata["suppress_reason"] = benignReason
			suppressedFinding.Metadata["score"] = 0
			s.accumulator.Add(virtPath, "Benign_Suppressed_File", suppressedFinding.Reason, report.SeverityInfo, 0, suppressedFinding)
		}
		s.logger.Debug("suppressing ELF-in-temp heuristic for known benign path",
			slog.String("path", virtPath),
			slog.String("reason", benignReason),
		)
	}

	inspectData := hashRes.Header
	if len(fileData) > 0 {
		inspectData = fileData
	}

	hHidden := CheckHiddenExecutableInSystemDirs(virtPath, mode, s.cfg)
	hSUID := CheckSuspiciousSUID(virtPath, mode, s.cfg)
	hFileCap := CheckFileCapabilities(virtPath, desc.File, mode, s.pkgDB, s.cfg)
	hWorldWritable := CheckWorldWritableInEtc(virtPath, mode, s.cfg)
	hKey := CheckSuspiciousPrivateKeyMaterial(virtPath, inspectData, s.pkgDB, s.cfg)
	hScripts := CheckAllSuspiciousScriptContent(virtPath, inspectData, s.pkgDB, s.cfg, os.FileMode(mode))
	// Registered domain IOCs referenced inside script/text content.
	hDomainIOC := s.iocEngine.CheckContentDomains(inspectData)
	hEntropyELF := CheckHighEntropyELF(virtPath, inspectData, s.cfg)
	hEntropyScript := CheckHighEntropyScript(virtPath, inspectData, s.cfg)
	hDecodes, decodeLayers, decodeYaraMatches := DecodeAndRescanWithYARA(ctx, virtPath, inspectData, s.pkgDB, s.cfg, s.memoryBudget, yScanner)

	// Archive member scanning: compressed payloads re-run the script
	// heuristics with per-member attribution (bounded extraction).
	hArchiveMembers, archiveErr := scanArchiveMembers(ctx, s.memoryBudget, virtPath, inspectData, s.cfg, s.pkgDB)
	if archiveErr != nil && ctx.Err() == nil {
		s.archiveErrors.Add(1)
		s.bus.PublishContext(ctx, events.Error{Time: time.Now(), Module: "archive", Path: virtPath, Err: archiveErr})
	}
	if len(hArchiveMembers) > 0 {
		hDecodes = append(hDecodes, hArchiveMembers...)
	}
	hTrojanPkg := CheckTrojanedPackageBinary(virtPath, hashRes.Hashes.MD5, hashRes.Hashes.SHA256, s.pkgDB, s.cfg)
	hELFMatches := AnalyzeELFExecutable(virtPath, inspectData, uint32(mode), s.pkgDB, s.cfg)

	// Cross-match statically extracted C2 endpoints against the IP IOC feed:
	// an embedded malicious C2 target is corroboration, not a live connection.
	for _, hm := range hELFMatches {
		if hm == nil || len(hm.C2Endpoints) == 0 {
			continue
		}
		for _, ep := range hm.C2Endpoints {
			ipStr := ep
			if i := strings.LastIndex(ep, ":"); i > 0 && !strings.Contains(ipStr[i+1:], ".") {
				ipStr = ipStr[:i] // strip :port
			}
			ip := net.ParseIP(ipStr)
			if ip == nil {
				continue
			}
			if m := s.iocEngine.CheckIP(ip); m != nil {
				hELFMatches = append(hELFMatches, &HeuristicMatch{
					Name:     "Network_IOC_Static_C2_Reference",
					Reason:   fmt.Sprintf("Unmanaged binary embeds C2 target %s matching a registered IP IOC (%s)", ep, m.Reason),
					Score:    75,
					Severity: report.SeverityWarning,
				})
				break
			}
		}
	}

	if hELF != nil || hHidden != nil || hSUID != nil || hFileCap != nil || hWorldWritable != nil || hKey != nil || len(hScripts) > 0 || hEntropyELF != nil || hEntropyScript != nil || len(hDecodes) > 0 || hTrojanPkg != nil || len(hELFMatches) > 0 || len(decodeYaraMatches) > 0 || hDomainIOC != nil || fuzzyMatch != nil {
		hasOtherSignal = true
	}

	// 5. Known-good allowlist check:
	isAllowlisted, _ := s.iocEngine.IsAllowlisted(hashRes.Hashes.SHA256)
	if isAllowlisted || isHashedOversize {
		hELF = nil
		hHidden = nil
		hSUID = nil
		hFileCap = nil
		hWorldWritable = nil
		hKey = nil
		hScripts = nil
		hEntropyELF = nil
		hEntropyScript = nil
		hDecodes = nil
		hTrojanPkg = nil
		hELFMatches = nil
		decodeYaraMatches = nil
		hDomainIOC = nil
		fuzzyMatch = nil
		pathMatch = nil // Suppress path heuristics if known-good hash matches or oversize
	}

	statSize := desc.Stat.Size
	// 6. YARA scanning from buffer
	var yaraMatches []yara.RuleMatch
	if s.yaraEngine != nil && s.yaraEngine.Enabled() && yScanner != nil && statSize <= s.cfg.Scan.YaraMaxFileSize && !isHashedOversize {
		if len(fileData) > 0 || statSize == 0 {
			target := yara.ScanTarget{
				Path:      virtPath,
				Filename:  base,
				Extension: filepath.Ext(virtPath),
				FileType:  "",
				Owner:     fmt.Sprint(uid),
				Data:      fileData,
			}
			matches, yErr := yScanner.Scan(target)
			if yErr != nil {
				s.signatureErrors.Add(1)
				s.bus.PublishContext(ctx, events.Error{Time: time.Now(), Module: "yara", Path: virtPath, Err: yErr})
			}
			if yErr == nil && len(matches) > 0 {
				yaraMatches = matches
			}
		}
	}

	if len(decodeYaraMatches) > 0 && !isAllowlisted && !isHashedOversize {
		for i := range decodeYaraMatches {
			if decodeYaraMatches[i].Metadata == nil {
				decodeYaraMatches[i].Metadata = make(map[string]interface{})
			}
			decodeYaraMatches[i].Metadata["obfuscation_layers"] = strings.Join(decodeLayers, " -> ")
			decodeYaraMatches[i].Metadata["deobfuscated"] = true
		}
		yaraMatches = append(yaraMatches, decodeYaraMatches...)
	}

	// 7. Check if this file qualifies as a YARA rule file
	if s.yaraEngine != nil && s.yaraEngine.Enabled() && len(yaraMatches) > 0 && looksLikeYaraRuleFile(virtPath, fileData, hasOtherSignal, statSize) {
		if yEngine, ok := s.yaraEngine.(interface{ RecordRuleFileSeen() }); ok {
			yEngine.RecordRuleFileSeen()
		}
		ruleFinding := report.NewFinding(
			"filesystem",
			report.SeverityInfo,
			virtPath,
			"looks like a YARA rule file",
			"YARA_Rule_File",
		)
		ruleFinding.Hashes["MD5"] = hashRes.Hashes.MD5
		ruleFinding.Hashes["SHA1"] = hashRes.Hashes.SHA1
		ruleFinding.Hashes["SHA256"] = hashRes.Hashes.SHA256
		ruleFinding.Metadata["score"] = 0
		ruleFinding.Metadata["is_rule_file"] = true
		ruleFinding.Metadata["yara_rule"] = yaraMatches[0].RuleName
		s.accumulator.Add(virtPath, "YARA_Rule_File", ruleFinding.Reason, report.SeverityInfo, 0, ruleFinding)
		yaraMatches = nil
	}

	// 8. Consolidate into findings
	var matchedReasons []string
	var matchedRules []string
	totalScore := 0
	maxRuleScore := 0
	highestSeverity := report.SeverityInfo
	var hasConfidenceHigh bool

	updateSeverity := func(sev report.Severity) {
		switch sev {
		case report.SeverityAlert:
			highestSeverity = report.SeverityAlert
		case report.SeverityWarning:
			if highestSeverity != report.SeverityAlert {
				highestSeverity = report.SeverityWarning
			}
		case report.SeverityNotice:
			if highestSeverity != report.SeverityAlert && highestSeverity != report.SeverityWarning {
				highestSeverity = report.SeverityNotice
			}
		}
	}

	ruleSeverities := make(map[string]string)

	if hashMatch != nil {
		matchedReasons = append(matchedReasons, hashMatch.Reason)
		matchedRules = append(matchedRules, hashMatch.RuleName)
		ruleSeverities[hashMatch.RuleName] = hashMatch.Severity.String()
		totalScore += hashMatch.Score
		if hashMatch.Score > maxRuleScore {
			maxRuleScore = hashMatch.Score
		}
		updateSeverity(hashMatch.Severity)
	}

	if pathMatch != nil {
		matchedReasons = append(matchedReasons, pathMatch.Reason)
		matchedRules = append(matchedRules, pathMatch.RuleName)
		ruleSeverities[pathMatch.RuleName] = pathMatch.Severity.String()
		totalScore += pathMatch.Score
		if pathMatch.Score > maxRuleScore {
			maxRuleScore = pathMatch.Score
		}
		updateSeverity(pathMatch.Severity)
	}

	if hDomainIOC != nil {
		matchedReasons = append(matchedReasons, hDomainIOC.Reason)
		matchedRules = append(matchedRules, hDomainIOC.RuleName)
		ruleSeverities[hDomainIOC.RuleName] = hDomainIOC.Severity.String()
		totalScore += hDomainIOC.Score
		if hDomainIOC.Score > maxRuleScore {
			maxRuleScore = hDomainIOC.Score
		}
		updateSeverity(hDomainIOC.Severity)
	}

	if fuzzyMatch != nil {
		matchedReasons = append(matchedReasons, fuzzyMatch.Reason)
		matchedRules = append(matchedRules, fuzzyMatch.RuleName)
		ruleSeverities[fuzzyMatch.RuleName] = fuzzyMatch.Severity.String()
		totalScore += fuzzyMatch.Score
		if fuzzyMatch.Score > maxRuleScore {
			maxRuleScore = fuzzyMatch.Score
		}
		updateSeverity(fuzzyMatch.Severity)
	}

	var hasTruncatedScript bool
	for _, hs := range hScripts {
		if hs != nil {
			matchedReasons = append(matchedReasons, hs.Reason)
			matchedRules = append(matchedRules, hs.Name)
			ruleSeverities[hs.Name] = hs.Severity.String()
			totalScore += hs.Score
			if hs.Score > maxRuleScore {
				maxRuleScore = hs.Score
			}
			updateSeverity(hs.Severity)
			if hs.Truncated {
				hasTruncatedScript = true
			}
		}
	}

	for _, hd := range hDecodes {
		if hd != nil {
			matchedReasons = append(matchedReasons, hd.Reason)
			matchedRules = append(matchedRules, hd.Name)
			ruleSeverities[hd.Name] = hd.Severity.String()
			totalScore += hd.Score
			if hd.Score > maxRuleScore {
				maxRuleScore = hd.Score
			}
			updateSeverity(hd.Severity)
		}
	}

	for _, hm := range []*HeuristicMatch{hELF, hHidden, hSUID, hFileCap, hWorldWritable, hKey, hEntropyELF, hEntropyScript, hTrojanPkg} {
		if hm != nil {
			matchedReasons = append(matchedReasons, hm.Reason)
			matchedRules = append(matchedRules, hm.Name)
			ruleSeverities[hm.Name] = hm.Severity.String()
			totalScore += hm.Score
			if hm.Score > maxRuleScore {
				maxRuleScore = hm.Score
			}
			updateSeverity(hm.Severity)
		}
	}
	var elfCorroboration []string
	for _, hm := range hELFMatches {
		if hm != nil {
			matchedReasons = append(matchedReasons, hm.Reason)
			matchedRules = append(matchedRules, hm.Name)
			ruleSeverities[hm.Name] = hm.Severity.String()
			totalScore += hm.Score
			if hm.Score > maxRuleScore {
				maxRuleScore = hm.Score
			}
			updateSeverity(hm.Severity)
			for _, sig := range hm.Corroboration {
				found := false
				for _, existing := range elfCorroboration {
					if existing == sig {
						found = true
						break
					}
				}
				if !found {
					elfCorroboration = append(elfCorroboration, sig)
				}
			}
		}
	}

	var yaraRuleNames []string
	var yaraNamespaces []string
	var yaraTags []string
	var yaraMatchedStrings []string

	var isPkgOwned bool
	var pkgName string
	if s.pkgDB != nil && s.pkgDB.IsAvailable() {
		pkgName, isPkgOwned = s.pkgDB.Owner(virtPath)
	}
	isPentestPath := isKnownPentestToolPath(virtPath)

	var hasPentestDowngrade bool
	var hasPackageDowngrade bool
	var originalYaraSeverities []string
	var hasExplicitAlertOrCritical bool
	var yaraDeclaredStrength report.EvidenceStrength

	for _, ym := range yaraMatches {
		if isAllowlisted && report.SeverityRank(ym.Severity) < report.SeverityRank(report.SeverityAlert) {
			if skippedSuppressed != nil {
				skippedSuppressed.Add(1)
			}
			suppressedFinding := report.NewFinding(
				"filesystem",
				report.SeverityInfo,
				virtPath,
				fmt.Sprintf("Allowlisted file (YARA match %s suppressed)", ym.RuleName),
				ym.RuleName,
			)
			suppressedFinding.Hashes["MD5"] = hashRes.Hashes.MD5
			suppressedFinding.Hashes["SHA1"] = hashRes.Hashes.SHA1
			suppressedFinding.Hashes["SHA256"] = hashRes.Hashes.SHA256
			suppressedFinding.Metadata["suppressed"] = true
			suppressedFinding.Metadata["suppress_reason"] = "allowlisted"
			suppressedFinding.Metadata["score"] = 0
			suppressedFinding.Metadata["yara_rule"] = ym.RuleName
			suppressedFinding.Metadata["yara_tags"] = ym.Tags
			s.accumulator.Add(virtPath, ym.RuleName, suppressedFinding.Reason, report.SeverityInfo, 0, suppressedFinding)
			continue
		}

		effectiveSev := ym.Severity
		effectiveScore := ym.Score
		isExplicitAlertOrCritical := false
		if ym.Metadata != nil {
			if sVal, ok := ym.Metadata["severity"].(string); ok {
				sUpper := strings.ToUpper(strings.TrimSpace(sVal))
				if sUpper == "ALERT" || sUpper == "CRITICAL" {
					isExplicitAlertOrCritical = true
					hasExplicitAlertOrCritical = true
				}
			}
			if esVal, ok := ym.Metadata["evidence_strength"].(string); ok {
				switch strings.ToUpper(strings.TrimSpace(esVal)) {
				case "DIRECT", "STRENGTHDIRECT":
					yaraDeclaredStrength = report.StrengthDirect
				case "CORROBORATED", "STRENGTHCORROBORATED":
					if yaraDeclaredStrength != report.StrengthDirect {
						yaraDeclaredStrength = report.StrengthCorroborated
					}
				case "CONTEXTUAL", "STRENGTHCONTEXTUAL":
					if yaraDeclaredStrength == "" {
						yaraDeclaredStrength = report.StrengthContextual
					}
				}
			}
		}

		isDoc := mode&0111 == 0 && (strings.Contains(virtPath, ".dist-info/") || strings.Contains(virtPath, ".egg-info/") ||
			strings.HasSuffix(virtPath, ".md") || strings.HasSuffix(virtPath, ".rst") || strings.HasSuffix(virtPath, ".txt"))
		isTestFixture := (isPkgOwned || strings.Contains(virtPath, "/usr/lib/") || strings.Contains(virtPath, "/usr/share/")) &&
			(strings.Contains(virtPath, "/test/") || strings.Contains(virtPath, "/tests/") || strings.HasPrefix(base, "test_") || strings.Contains(base, "_test."))

		if s.cfg.Scan.TrustInstalledPentestTools && isPentestPath {
			effectiveSev = report.SeverityInfo
			effectiveScore = 0
			hasPentestDowngrade = true
			originalYaraSeverities = append(originalYaraSeverities, ym.Severity.String())
		} else if isDoc {
			effectiveSev = report.SeverityNotice
			if effectiveScore >= config.DefaultScoreYaraWarning {
				effectiveScore = config.DefaultScoreYaraWarning - 1
			}
			hasPackageDowngrade = true
			originalYaraSeverities = append(originalYaraSeverities, ym.Severity.String())
		} else if isTestFixture && isPkgOwned {
			effectiveSev = report.SeverityNotice
			if effectiveScore >= config.DefaultScoreYaraWarning {
				effectiveScore = config.DefaultScoreYaraWarning - 1
			}
			hasPackageDowngrade = true
			originalYaraSeverities = append(originalYaraSeverities, ym.Severity.String())
		} else if isPkgOwned && !isExplicitAlertOrCritical {
			switch ym.Severity {
			case report.SeverityAlert:
				effectiveSev = report.SeverityWarning
				if effectiveScore > config.DefaultScoreYaraStrong {
					effectiveScore = config.DefaultScoreYaraStrong
				}
			case report.SeverityWarning:
				effectiveSev = report.SeverityNotice
				if effectiveScore >= config.DefaultScoreYaraWarning {
					effectiveScore = config.DefaultScoreYaraWarning - 1
				}
			case report.SeverityNotice:
				effectiveSev = report.SeverityNotice
			}
			hasPackageDowngrade = true
			originalYaraSeverities = append(originalYaraSeverities, ym.Severity.String())
		}

		yaraRuleNames = append(yaraRuleNames, ym.RuleName)
		if ym.Namespace != "" {
			yaraNamespaces = append(yaraNamespaces, ym.Namespace)
		}
		yaraTags = append(yaraTags, ym.Tags...)
		yaraMatchedStrings = append(yaraMatchedStrings, ym.MatchedStrings...)

		reasonStr := fmt.Sprintf("YARA match: %s", ym.RuleName)
		if len(ym.MatchedStrings) > 0 {
			reasonStr = fmt.Sprintf("YARA match: %s (%s)", ym.RuleName, strings.Join(ym.MatchedStrings, ", "))
		}
		matchedReasons = append(matchedReasons, reasonStr)
		matchedRules = append(matchedRules, ym.RuleName)
		ruleSeverities[ym.RuleName] = effectiveSev.String()
		totalScore += effectiveScore
		if effectiveScore > maxRuleScore {
			maxRuleScore = effectiveScore
		}
		updateSeverity(effectiveSev)
		if strings.EqualFold(ym.Confidence, "high") {
			hasConfidenceHigh = true
		}
	}

	// If any matches occurred, add to accumulator for grouping by (rule, parentDir)
	if len(matchedReasons) > 0 {
		reason := strings.Join(matchedReasons, " | ")
		primaryRule := matchedRules[0]
		for _, r := range matchedRules {
			if ruleSeverities[r] == highestSeverity.String() {
				primaryRule = r
				break
			}
		}
		var contributing []string
		if len(matchedRules) > 1 {
			contributing = matchedRules[1:]
		}

		f := report.NewFinding("filesystem", highestSeverity, virtPath, reason, primaryRule)
		if hashMatch != nil && hashMatch.IsHashMatch {
			f.EvidenceStrength = report.StrengthDirect
			f.Metadata["hash_match"] = true
			f.Metadata["is_ioc_match"] = true
		} else if hasExplicitAlertOrCritical && yaraDeclaredStrength == "" {
			yaraDeclaredStrength = report.StrengthDirect
		}
		if yaraDeclaredStrength != "" {
			f.EvidenceStrength = yaraDeclaredStrength
		}
		f.Hashes["MD5"] = hashRes.Hashes.MD5
		f.Hashes["SHA1"] = hashRes.Hashes.SHA1
		f.Hashes["SHA256"] = hashRes.Hashes.SHA256
		if tlshHash != "" {
			f.Hashes["TLSH"] = tlshHash
		}
		// The displayed score anchors to the strongest single rule; additional
		// matched rules add a bounded corroboration bonus (not a sum), so a
		// handful of NOTICEs never presents as score 100. Severity derives from
		// the highest rule either way.
		displayScore := maxRuleScore
		if extra := (len(matchedRules) - 1) * 5; extra > 0 {
			if extra > 15 {
				extra = 15
			}
			displayScore += extra
		}
		if displayScore > 100 {
			displayScore = 100
		}
		f.Metadata["score"] = displayScore
		f.Metadata["size"] = hashRes.BytesRead
		f.Metadata["rule_severities"] = ruleSeverities
		if len(elfCorroboration) > 0 {
			f.Metadata["elf_corroboration"] = elfCorroboration
		}
		if len(decodeLayers) > 0 {
			f.Metadata["decode_layers"] = decodeLayers
		}
		if hasTruncatedScript {
			f.Metadata["script_scan_truncated"] = true
		}
		if len(inspectData) >= 512 && report.SeverityRank(highestSeverity) >= report.SeverityRank(report.SeverityWarning) {
			if ent := ShannonEntropy(inspectData); ent > 7.2 {
				f.Metadata["high_entropy"] = true
				f.Metadata["entropy"] = math.Round(ent*100) / 100
				if bonus, ok := f.Metadata["score"].(int); ok && bonus+10 <= 100 {
					f.Metadata["score"] = bonus + 10
				}
			}
		}
		if hasConfidenceHigh {
			f.Metadata["confidence"] = "high"
		}
		if len(yaraRuleNames) > 0 {
			f.Metadata["yara_rules"] = yaraRuleNames
			f.Metadata["yara_rule"] = yaraRuleNames[0]
		}
		if len(yaraNamespaces) > 0 {
			f.Metadata["yara_namespaces"] = yaraNamespaces
		}
		if len(yaraTags) > 0 {
			f.Metadata["yara_tags"] = yaraTags
		}
		if len(yaraMatchedStrings) > 0 {
			f.Metadata["yara_matched_strings"] = yaraMatchedStrings
		}
		if isPkgOwned {
			f.Metadata["known_package_owned"] = true
			f.Metadata["package_name"] = pkgName
		}
		if hasPentestDowngrade {
			f.Metadata["pentest_tool_path"] = true
			if len(originalYaraSeverities) > 0 {
				f.Metadata["original_severity"] = originalYaraSeverities[0]
			}
		} else if hasPackageDowngrade {
			if len(originalYaraSeverities) > 0 {
				f.Metadata["original_severity"] = originalYaraSeverities[0]
			}
		}

		detectorType := "heuristic"
		if len(yaraRuleNames) > 0 {
			detectorType = "yara"
		} else if hashMatch != nil || pathMatch != nil {
			detectorType = "ioc"
		}

		pkgStatus := "unowned"
		if isPkgOwned {
			pkgStatus = "owned_unverified"
		}

		f.EvidenceRecord = &report.EvidenceRecord{
			DetectorType:          detectorType,
			RuleName:              primaryRule,
			TargetPath:            virtPath,
			SHA256:                hashRes.Hashes.SHA256,
			FileMode:              mode,
			OwnerUID:              uid,
			PackageName:           pkgName,
			PackageStatus:         pkgStatus,
			ContributingDetectors: contributing,
		}

		// Matched-line snippet from the in-memory buffer: prefer the primary
		// rule's own match offset, then original-buffer YARA offsets. Matches
		// from decode layers reference the deobfuscated content, not this
		// buffer, so their offsets are skipped.
		snippetOffset := heuristicMatchOffset(primaryRule, inspectData)
		if snippetOffset < 0 {
			for _, ym := range yaraMatches {
				if deobf, ok := ym.Metadata["deobfuscated"].(bool); ok && deobf {
					continue
				}
				if ym.FirstOffset >= 0 && ym.FirstOffset < len(inspectData) {
					snippetOffset = ym.FirstOffset
					break
				}
			}
		}
		if snippetOffset >= 0 {
			f.Snippet = report.CaptureSnippet(inspectData, snippetOffset)
			if lineText, lineNo := f.Snippet.MatchedLine(); lineNo > 0 {
				f.EvidenceRecord.LineContent = lineText
				f.EvidenceRecord.LineNumber = lineNo
			}
		}

		isDoc := mode&0111 == 0 && (strings.Contains(virtPath, ".dist-info/") || strings.Contains(virtPath, ".egg-info/") ||
			strings.HasSuffix(virtPath, ".md") || strings.HasSuffix(virtPath, ".rst") || strings.HasSuffix(virtPath, ".txt"))
		isTestFixture := (isPkgOwned || strings.Contains(virtPath, "/usr/lib/") || strings.Contains(virtPath, "/usr/share/")) &&
			(strings.Contains(virtPath, "/test/") || strings.Contains(virtPath, "/tests/") || strings.HasPrefix(base, "test_") || strings.Contains(base, "_test."))

		if hELF != nil && hELF.Name == "Heuristic_ELF_In_Temp_BuildTree" {
			f.EvidenceRecord.ContextProfile = "build_tree"
		}

		// A static ELF anomaly reaches MALICIOUS only when at least two
		// independent in-file aggravation signals corroborate it AND the file
		// is not package-managed; a lone capability combo (e.g. a self-built
		// network tool in ~/.local/bin) stays SUSPICIOUS for analyst review,
		// and verified package ownership outranks static anomalies (a distro
		// shipping an occasional UPX-packed or RWX binary is not a trojan).
		if len(elfCorroboration) >= 2 && !isPkgOwned {
			report.DetermineVerdict(&f, s.pkgDB, (mode&0111) != 0, isDoc, isTestFixture, elfCorroboration)
		} else {
			report.DetermineVerdict(&f, s.pkgDB, (mode&0111) != 0, isDoc, isTestFixture, nil)
		}

		// Operator false-positive filters: a known-benign rule hit on a
		// filtered path downgrades to INFO with an auditable note. The
		// finding stays visible — suppression is never silent.
		if flt := s.fpFilters.Match(primaryRule, virtPath, reason); flt != nil && hashMatch == nil {
			f.Severity = report.SeverityInfo
			f.Verdict = report.VerdictSafe
			f.Confidence = report.ConfidenceLow
			f.Reason = fmt.Sprintf("%s | FP filter: %s", f.Reason, flt.Note)
			if f.EvidenceRecord != nil {
				f.EvidenceRecord.ConfidenceRationale = "Suppressed by operator false-positive filter: " + flt.Note
			}
			f.Metadata["fp_filtered"] = true
		}

		// Keep per-rule attribution consistent with the adjudicated finding: when the
		// verdict engine demotes the finding (contextual/package/pentest downgrades),
		// per-rule severities that exceeded the effective severity clamp down with it,
		// so the TopRules summary never advertises a higher level than the finding
		// table shows for the same detection. Lower attributions are preserved.
		if sevs, ok := f.Metadata["rule_severities"].(map[string]string); ok {
			for name, sv := range sevs {
				if rankSeverity(report.Severity(sv)) > rankSeverity(f.Severity) {
					sevs[name] = f.Severity.String()
				}
			}
		}

		s.accumulator.Add(virtPath, primaryRule, reason, f.Severity, totalScore, f)
	}

	return true, isHashedOversize, nil
}

// looksLikeYaraRuleFile determines if a file qualifies as a YARA rule file.
func looksLikeYaraRuleFile(path string, data []byte, hasOtherSignal bool, descSize int64) bool {
	if hasOtherSignal {
		return false
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".yar" && ext != ".yara" {
		return false
	}
	if descSize > 2*1024*1024 || len(data) == 0 {
		return false
	}
	// Reject files with NUL bytes (binary files)
	if bytes.IndexByte(data, 0) != -1 {
		return false
	}
	// Reject ELF files
	if bytes.HasPrefix(data, []byte("\x7fELF")) {
		return false
	}
	// Reject scripts with shebang
	if bytes.HasPrefix(data, []byte("#!")) {
		return false
	}
	strData := string(data)
	if !strings.Contains(strData, "rule ") || !strings.Contains(strData, "{") || !strings.Contains(strData, "}") {
		return false
	}
	return true
}

var pentestToolPathPrefixes = []string{
	"/usr/share/metasploit-framework",
	"/usr/share/windows-resources",
	"/usr/share/powershell-empire",
	"/usr/share/exploitdb",
	"/usr/share/peass",
	"/usr/lib/python3/dist-packages/pypykatz",
	"/usr/lib/python3/dist-packages/nxc",
}

func isKnownPentestToolPath(path string) bool {
	clean := filepath.Clean(path)
	for _, prefix := range pentestToolPathPrefixes {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") || strings.HasPrefix(clean, prefix+"-") || strings.HasPrefix(clean, prefix+".") {
			return true
		}
	}
	return false
}
