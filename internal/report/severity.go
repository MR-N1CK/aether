package report

// Canonical severity taxonomy.
//
// Historically the finding vocabulary carried eight levels (CRITICAL, ALERT,
// HIGH, MEDIUM, WARNING, LOW, NOTICE, INFO), but detectors only ever emit
// the four canonical bands, and every output surface re-bucketed the legacy
// levels slightly differently: the palette colored HIGH as alert while the
// TUI and plain cards rendered it as warning, and MEDIUM swung between
// warning and notice. That drift meant the same finding could wear three
// different colors depending on which surface an analyst was reading.
//
// CanonicalSeverity is now the single mapping every surface consumes. It
// folds the legacy vocabulary onto the four canonical bands, matching the
// SeverityRank ordering (HIGH shares WARNING's rank; MEDIUM and LOW sit
// with NOTICE and INFO respectively):
//
//	CRITICAL, ALERT        -> ALERT    (loud)
//	HIGH, WARNING          -> WARNING  (review)
//	MEDIUM, NOTICE         -> NOTICE   (elevated informational)
//	LOW, INFO, unknown     -> INFO     (baseline observation)
//
// Detectors should emit only the canonical four; the legacy names remain
// accepted input so old rulesets, baselines, and third-party YARA metadata
// keep rendering coherently instead of falling through to unstyled badges.
func CanonicalSeverity(s Severity) Severity {
	switch s {
	case SeverityCritical, SeverityAlert:
		return SeverityAlert
	case SeverityHigh, SeverityWarning:
		return SeverityWarning
	case SeverityMedium, SeverityNotice:
		return SeverityNotice
	default:
		return SeverityInfo
	}
}
