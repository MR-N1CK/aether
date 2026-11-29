package realworld

import (
	"fmt"
	"strings"

	"aether/internal/events"
	"aether/internal/report"
)

// AssessmentSynthesizer creates executive system assessments from findings and visibility gaps.
type AssessmentSynthesizer struct{}

// NewAssessmentSynthesizer constructs an AssessmentSynthesizer.
func NewAssessmentSynthesizer() *AssessmentSynthesizer {
	return &AssessmentSynthesizer{}
}

// Synthesize produces a ComprehensiveSystemAssessment adhering strictly to the contract schema and invariants.
func (s *AssessmentSynthesizer) Synthesize(findings []report.Finding, gaps []CoverageGap) ComprehensiveSystemAssessment {
	var alerts, warnings, notices, infos, unknowns int
	critical := make([]report.Finding, 0)
	suspicious := make([]report.Finding, 0)

	for _, f := range findings {
		switch f.Severity {
		case report.SeverityAlert, report.SeverityCritical:
			alerts++
			critical = append(critical, f)
		case report.SeverityWarning, report.SeverityHigh, report.SeverityMedium:
			warnings++
			suspicious = append(suspicious, f)
		case report.SeverityNotice, report.SeverityLow:
			notices++
		case report.SeverityInfo:
			infos++
		}

		if f.Verdict == report.VerdictUnknown {
			unknowns++
		}
	}

	var posture SystemPosture
	var rationale string

	hasOperationalNotice := false
	for _, f := range findings {
		if f.Severity == report.SeverityNotice && (f.RuleName == "Process_Deleted_Binary_Replaced" || strings.Contains(strings.ToLower(f.Reason), "restart needed")) {
			hasOperationalNotice = true
			break
		}
	}

	// Invariant:
	// 1. Alerts > 0 -> HIGH_RISK
	// 2. Unknowns > 0 or CoverageGaps > 0 without alerts -> LIMITED_VISIBILITY
	// 3. Warnings > 0 or hasOperationalNotice -> ATTENTION_REQUIRED
	// 4. Else -> SAFE
	if alerts > 0 {
		posture = PostureHighRisk
		rationale = fmt.Sprintf("High risk detected: %d confirmed alert(s) requiring immediate containment.", alerts)
	} else if len(gaps) > 0 || unknowns > 0 {
		posture = PostureLimitedVisibility
		totalHidden := len(gaps) + unknowns
		rationale = fmt.Sprintf("Limited visibility: %d inspection gap(s) or unknown observation(s). Review the recorded limits before drawing a system-wide conclusion.", totalHidden)
	} else if warnings > 0 || hasOperationalNotice {
		posture = PostureAttentionRequired
		if hasOperationalNotice && warnings == 0 {
			rationale = "Attention required: pending daemon restart detected post-package upgrade."
		} else {
			rationale = fmt.Sprintf("Attention required: %d suspicious anomaly/warning(s) detected.", warnings)
		}
	} else {
		posture = PostureSafe
		rationale = "No threat indicators detected within the inspected scope; this does not establish the absence of compromise."
	}

	var actions []PrioritizedAction
	if alerts > 0 {
		actions = append(actions, PrioritizedAction{
			Priority:    1,
			Title:       "Isolate and Contain Active Threats",
			Description: "Immediate containment required for identified malicious processes and scripts.",
			Command:     "aether scan --full --plain",
		})
	}
	if posture == PostureLimitedVisibility || len(gaps) > 0 || unknowns > 0 {
		actions = append(actions, PrioritizedAction{
			Priority:    2,
			Title:       "Review Inspection Gaps",
			Description: "Review each gap and its remediation. Privileges, scan limits, unsupported inputs, and collection failures require different remedies.",
		})
		for _, gap := range gaps {
			lower := strings.ToLower(gap.Reason)
			if strings.Contains(lower, "eacces") || strings.Contains(lower, "permission") {
				actions = append(actions, PrioritizedAction{Priority: 2, Title: "Retry Permission-Limited Collection", Description: "Elevated privileges may resolve the recorded permission gaps; other inspection limits still apply.", Command: "sudo aether scan --full"})
				break
			}
		}
	}
	if (warnings > 0 || hasOperationalNotice) && alerts == 0 {
		actions = append(actions, PrioritizedAction{
			Priority:    3,
			Title:       "Review Anomalies and Pending Daemons",
			Description: "Investigate flagged warnings, unmapped sockets, or restart services running replaced executables.",
			Command:     "systemctl daemon-reload && systemctl restart <service>",
		})
	}
	if len(actions) == 0 {
		actions = append(actions, PrioritizedAction{
			Priority:    4,
			Title:       "Maintain Standard Baseline Monitoring",
			Description: "No threat indicators were detected in this inspection. Continue routine auditing sweeps.",
			Command:     "aether scan --quick",
		})
	}

	return ComprehensiveSystemAssessment{
		Posture:            posture,
		SummaryRationale:   rationale,
		TotalFindings:      len(findings),
		AlertsCount:        alerts,
		WarningsCount:      warnings,
		NoticesCount:       notices,
		InfosCount:         infos,
		UnknownsCount:      unknowns,
		CriticalFindings:   critical,
		SuspiciousFindings: suspicious,
		VisibilityGaps:     gaps,
		NextActions:        actions,
	}
}

// CollectCoverageGaps derives standardized CoverageGap records from subsystem coverage statistics.
func CollectCoverageGaps(
	cov *events.CoverageStats,
	procCov *events.ProcessCoverageStats,
	usersCov *events.UsersCoverageStats,
	persistCov *events.PersistenceCoverageStats,
	netCov *events.NetworkCoverageStats,
	kernelCov *events.KernelCoverageStats,
) []CoverageGap {
	var gaps []CoverageGap

	if cov != nil && cov.SkippedPermission > 0 {
		gaps = append(gaps, CoverageGap{
			Subsystem:   "filesystem",
			TargetPath:  "filesystem paths",
			Reason:      fmt.Sprintf("EACCES: %d file(s) skipped due to permission denial", cov.SkippedPermission),
			Remediation: "Re-run scan with elevated root or CAP_DAC_OVERRIDE permissions.",
		})
	}
	if cov != nil {
		for _, limit := range []struct {
			count       int64
			reason      string
			remediation string
		}{
			{cov.SkippedOversize, "file(s) exceeded the inspection size limit", "Review size limits and inspect these files separately with bounded resources."},
			{cov.HashedOversize, "file(s) received hash-only inspection", "Hash-only inspection does not cover unknown content; inspect these files separately."},
			{cov.SkippedTimeout, "file(s) timed out", "Review storage health and retry timed-out targets with an appropriate time budget."},
			{cov.SkippedVanished, "file(s) vanished during collection", "Collect a stable snapshot and repeat the inspection."},
			{cov.SkippedExcluded, "path(s) were excluded", "Review exclusions against the intended investigation scope."},
			{cov.SkippedError, "file(s) could not be inspected due to collection errors", "Review collection errors and retry affected targets."},
			{cov.ArchiveIncomplete, "archive(s) received incomplete member inspection", "Review archive errors, resource limits, and unsupported archive features; inspect unresolved members separately."},
		} {
			if limit.count > 0 {
				gaps = append(gaps, CoverageGap{Subsystem: "filesystem", TargetPath: "filesystem paths", Reason: fmt.Sprintf("%d %s", limit.count, limit.reason), Remediation: limit.remediation})
			}
		}
	}

	if procCov != nil {
		if procCov.SkippedPermission > 0 || procCov.Limited > 0 {
			gaps = append(gaps, CoverageGap{
				Subsystem:   "process",
				TargetPath:  "/proc",
				Reason:      fmt.Sprintf("EACCES: %d process(es) had unreadable /proc/<pid>/exe or memory maps", procCov.SkippedPermission+procCov.Limited),
				Remediation: "Execute scan as root (or CAP_SYS_PTRACE) to inspect processes owned by other users.",
			})
		}
	}

	if usersCov != nil {
		if !usersCov.ShadowReadable || usersCov.ShadowGapNonRoot {
			gaps = append(gaps, CoverageGap{
				Subsystem:   "users",
				TargetPath:  "/etc/shadow",
				Reason:      "EACCES: password hash database (/etc/shadow) is unreadable by non-root user",
				Remediation: "Execute scan with sudo to verify password hashes and legacy algorithms.",
			})
		}
	}

	if persistCov != nil {
		for _, up := range persistCov.UnreadablePaths {
			gaps = append(gaps, CoverageGap{
				Subsystem:   "persistence",
				TargetPath:  up.Path,
				Reason:      up.Reason,
				Remediation: "Execute scan with sudo to inspect privileged persistence definitions.",
			})
		}
	}

	if netCov != nil {
		if netCov.UnmappedSocketsNonRoot > 0 {
			gaps = append(gaps, CoverageGap{
				Subsystem:   "network",
				TargetPath:  "/proc/net",
				Reason:      fmt.Sprintf("EACCES: %d socket(s) could not be mapped to process owners", netCov.UnmappedSocketsNonRoot),
				Remediation: "Execute scan as root to resolve socket inode ownership across users.",
			})
		}
	}

	if kernelCov != nil {
		if kernelCov.GapsNote != "" {
			gaps = append(gaps, CoverageGap{
				Subsystem:   "kernel",
				TargetPath:  "/sys/module",
				Reason:      kernelCov.GapsNote,
				Remediation: "Review the kernel collector's stated limits; live kernel memory and firmware require separate examination.",
			})
		}
	}

	return gaps
}

// SynthesizeFromScan compiles a ComprehensiveSystemAssessment directly from an events.ScanFinished event.
func (s *AssessmentSynthesizer) SynthesizeFromScan(findings []report.Finding, sf events.ScanFinished) ComprehensiveSystemAssessment {
	gaps := CollectCoverageGaps(
		&sf.Coverage,
		sf.ProcessCoverage,
		sf.UsersCoverage,
		sf.PersistenceCoverage,
		sf.NetworkCoverage,
		sf.KernelCoverage,
	)
	for _, module := range sf.ModulesNotRun {
		if strings.Contains(strings.ToLower(module), "not applicable") {
			continue
		}
		gaps = append(gaps, CoverageGap{Subsystem: "engine", TargetPath: module, Reason: "Inspection module did not run", Remediation: "Review module status and enable or repair the collector when applicable."})
	}
	if yc := sf.YARACoverage; yc != nil && (yc.RulesFailed > 0 || yc.SkippedError > 0 || yc.SkippedTimeout > 0 || yc.SkippedOversize > 0 || yc.NotRunReason != "") {
		gaps = append(gaps, CoverageGap{Subsystem: "yara", TargetPath: "signature inspection", Reason: fmt.Sprintf("Signature coverage incomplete: %d failed rule source(s), %d error(s), %d timeout(s), %d oversize skip(s). %s", yc.RulesFailed, yc.SkippedError, yc.SkippedTimeout, yc.SkippedOversize, yc.NotRunReason), Remediation: "Review failed rules and skipped targets; retry with a supported engine and appropriate resource limits."})
	}
	if sf.Partial && len(gaps) == 0 {
		gaps = append(gaps, CoverageGap{Subsystem: "scan", TargetPath: "requested scope", Reason: "Scan reported partial inspection coverage", Remediation: "Review scan status, privileges, and target exclusions."})
	}
	if sf.FilesScanned == 0 && sf.ProcessCoverage == nil && sf.UsersCoverage == nil && sf.PersistenceCoverage == nil && sf.NetworkCoverage == nil && sf.KernelCoverage == nil {
		gaps = append(gaps, CoverageGap{Subsystem: "scan", TargetPath: "requested scope", Reason: "No inspected targets or subsystem coverage recorded", Remediation: "Check target selection and collector status before drawing a conclusion."})
	}

	if len(findings) == 0 {
		for i := 0; i < sf.Alerts; i++ {
			findings = append(findings, report.Finding{Severity: report.SeverityAlert})
		}
		for i := 0; i < sf.Warnings; i++ {
			findings = append(findings, report.Finding{Severity: report.SeverityWarning})
		}
		for i := 0; i < sf.Notices; i++ {
			findings = append(findings, report.Finding{Severity: report.SeverityNotice})
		}
		for i := 0; i < sf.Infos; i++ {
			findings = append(findings, report.Finding{Severity: report.SeverityInfo})
		}
	}

	return s.Synthesize(findings, gaps)
}
