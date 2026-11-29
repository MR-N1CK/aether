package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// Reporter handles storing, streaming, and summarizing scan findings concurrently.
type Reporter interface {
	// Report records a new finding in a thread-safe manner.
	Report(f Finding)
	// Findings returns a snapshot copy of all recorded findings.
	Findings() []Finding
	// Summary returns finding counts by severity.
	Summary() (total int, alerts int, warnings int, notices int, infos int)
	// Close flushes any pending writes and closes open file handles.
	Close() error
}

// Finalizer replaces streamed observations with the authoritative post-correlation result.
type Finalizer interface {
	Finalize(findings []Finding) error
}

// SortFindings sorts a slice of findings deterministically by (Path, LineNumber, RuleName).
func SortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		if findings[i].LineNumber != findings[j].LineNumber {
			return findings[i].LineNumber < findings[j].LineNumber
		}
		return findings[i].RuleName < findings[j].RuleName
	})
}

// ConcurrentReporter is a thread-safe implementation of Reporter.
type ConcurrentReporter struct {
	mu          sync.RWMutex
	findings    []Finding
	jsonFile    *os.File
	jsonEncoder *json.Encoder
	writer      io.Writer
	finalized   bool
	finalErr    error
	jsonPath    string
}

// NewConcurrentReporter initializes a thread-safe reporter. If jsonPath is provided,
// canonical findings are written as newline-delimited JSON during finalization.
func NewConcurrentReporter(jsonPath string) (*ConcurrentReporter, error) {
	cr := &ConcurrentReporter{
		findings: make([]Finding, 0),
	}

	if jsonPath != "" {
		if jsonPath == "-" {
			cr.writer = os.Stdout
			cr.jsonEncoder = json.NewEncoder(os.Stdout)
		} else {
			if info, err := os.Lstat(jsonPath); err == nil && !info.Mode().IsRegular() {
				return nil, fmt.Errorf("JSON output must be a regular file: %s", jsonPath)
			}
			if info, err := os.Stat(filepath.Dir(jsonPath)); err != nil || !info.IsDir() {
				return nil, fmt.Errorf("JSON output directory is unavailable: %s", filepath.Dir(jsonPath))
			}
			cr.jsonPath = jsonPath
		}
	}

	return cr, nil
}

// Report safely buffers an observation; JSON is written only by Finalize.
func (r *ConcurrentReporter) Report(f Finding) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finalized {
		return
	}
	r.findings = append(r.findings, f)
}

// Finalize stores and writes the canonical scan result after correlation.
func (r *ConcurrentReporter) Finalize(findings []Finding) (finalErr error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finalized {
		return r.finalErr
	}
	r.findings = CloneFindings(findings)
	SortFindings(r.findings)
	r.finalized = true
	defer func() { r.finalErr = finalErr }()
	if r.jsonPath != "" {
		if info, err := os.Lstat(r.jsonPath); err == nil && !info.Mode().IsRegular() {
			return fmt.Errorf("JSON output must be a regular file: %s", r.jsonPath)
		}
		file, err := os.CreateTemp(filepath.Dir(r.jsonPath), ".aether-json-*.tmp")
		if err != nil {
			return fmt.Errorf("create JSON report: %w", err)
		}
		r.jsonFile, r.jsonEncoder = file, json.NewEncoder(file)
		defer func() {
			_ = file.Close()
			_ = os.Remove(file.Name())
			r.jsonFile, r.jsonEncoder = nil, nil
		}()
	}
	if r.jsonEncoder == nil {
		return nil
	}
	for _, f := range r.findings {
		if err := r.jsonEncoder.Encode(f); err != nil {
			r.finalErr = fmt.Errorf("write final finding JSON: %w", err)
			return r.finalErr
		}
	}
	if r.jsonFile != nil {
		if err := r.jsonFile.Sync(); err != nil {
			r.finalErr = fmt.Errorf("sync final finding JSON: %w", err)
			return r.finalErr
		}
		if err := r.jsonFile.Close(); err != nil {
			r.finalErr = fmt.Errorf("close final finding JSON: %w", err)
			return r.finalErr
		}
		if err := os.Rename(r.jsonFile.Name(), r.jsonPath); err != nil {
			return fmt.Errorf("replace JSON report: %w", err)
		}
	}
	return nil
}

// Findings returns a deterministically sorted copy of all recorded findings.
func (r *ConcurrentReporter) Findings() []Finding {
	r.mu.RLock()
	defer r.mu.RUnlock()

	copied := CloneFindings(r.findings)
	SortFindings(copied)
	return copied
}

// Summary calculates the tally of findings by severity in a thread-safe manner.
func (r *ConcurrentReporter) Summary() (total int, alerts int, warnings int, notices int, infos int) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	total = len(r.findings)
	for _, f := range r.findings {
		switch f.Severity {
		case SeverityAlert:
			alerts++
		case SeverityWarning:
			warnings++
		case SeverityNotice:
			notices++
		case SeverityInfo:
			infos++
		}
	}
	return
}

// Close flushes and closes the report file handle if open.
func (r *ConcurrentReporter) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.jsonFile != nil {
		err := r.jsonFile.Sync()
		closeErr := r.jsonFile.Close()
		r.jsonFile = nil
		r.jsonEncoder = nil
		if err != nil {
			return err
		}
		return closeErr
	}
	return r.finalErr
}

// FindingAccumulator collects findings during a scan sweep and provides post-scan correlation.
type FindingAccumulator struct {
	mu       sync.RWMutex
	findings []Finding
}

// NewFindingAccumulator creates an initialized FindingAccumulator.
func NewFindingAccumulator() *FindingAccumulator {
	return &FindingAccumulator{
		findings: make([]Finding, 0),
	}
}

// Report safely appends a finding.
func (a *FindingAccumulator) Report(f Finding) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.findings = append(a.findings, f)
}

// Findings returns a deterministically sorted snapshot of accumulated findings.
func (a *FindingAccumulator) Findings() []Finding {
	a.mu.RLock()
	defer a.mu.RUnlock()
	copied := make([]Finding, len(a.findings))
	copy(copied, a.findings)
	SortFindings(copied)
	return copied
}

// CorrelateAndGet executes the cross-domain correlation pass and returns the findings.
func (a *FindingAccumulator) CorrelateAndGet() []Finding {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.findings = CorrelateFindings(a.findings)
	copied := make([]Finding, len(a.findings))
	copy(copied, a.findings)
	SortFindings(copied)
	return copied
}
