package rulespack

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"aether/internal/config"
	"aether/internal/yara"
)

// Result summarizes a starter-pack build.
type Result struct {
	Source          string
	DownloadedBytes int64
	RawRules        int
	Deduped         int
	Valid           int
	Invalid         int
	FPDropped       int
	Written         int
	OutFile         string
	AttributionFile string
	DroppedNames    []string
	Validator       string
}

// Options controls a starter-pack build.
type Options struct {
	SourceURL string // empty -> DefaultSourceURL
	LocalFile string // optional local zip/yar (offline mode; skips download)
	OutDir    string // required
	BenignDir string // optional clean reference dir for FP filtering
	MaxRules  int    // 0 -> unlimited
	Timeout   time.Duration
}

// Build runs the full starter-pack pipeline: fetch -> extract -> split ->
// dedupe -> per-rule validation -> benign-dir FP filter -> cap -> write
// vetted pack + attribution manifest.
func Build(ctx context.Context, cfg *config.Config, opt Options) (*Result, error) {
	if opt.OutDir == "" {
		return nil, fmt.Errorf("output directory (--out) is required")
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Minute
	}

	res := &Result{DroppedNames: []string{}}

	raw, err := fetchSource(ctx, opt)
	if err != nil {
		return nil, err
	}
	res.DownloadedBytes = int64(len(raw))
	res.Source = opt.LocalFile
	if res.Source == "" {
		res.Source = opt.SourceURL
		if res.Source == "" {
			res.Source = DefaultSourceURL
		}
	}

	files, err := extractRuleFiles(raw, opt.LocalFile)
	if err != nil {
		return nil, err
	}

	// Split + dedupe by rule name (first occurrence wins).
	seen := map[string]bool{}
	var cands []candidate
	for _, f := range files {
		for _, block := range splitRules(string(f)) {
			res.RawRules++
			name := ruleName(block)
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			cands = append(cands, candidate{name: name, text: block})
		}
	}
	res.Deduped = len(cands)

	// Per-rule validation. Strategy: strict YARA-X compilation when the
	// engine is compiled in (CGO build — the same compiler `rules validate`
	// uses); the lenient fallback parse otherwise (still catches module /
	// import failures and structurally broken blocks). The chosen validator
	// is reported so operators know how deep the vetting went.
	var valid []candidate
	tmpDir, err := os.MkdirTemp("", "aether-rulespack-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	strictMode := yara.StrictValidatorAvailable()
	for _, c := range cands {
		cDir := filepath.Join(tmpDir, sanitizeName(c.name))
		if err := os.MkdirAll(cDir, 0o755); err != nil {
			res.Invalid++
			res.DroppedNames = append(res.DroppedNames, c.name+" (io)")
			continue
		}
		p := filepath.Join(cDir, "rule.yar")
		if err := os.WriteFile(p, []byte(c.text), 0o644); err != nil {
			res.Invalid++
			res.DroppedNames = append(res.DroppedNames, c.name+" (io)")
			continue
		}
		ok := true
		if strictMode {
			vres, verr := yara.ValidateRulesDir(cDir)
			if verr != nil {
				ok = false
			} else if vres != nil && vres.FilesFailed > 0 {
				ok = false
			} else if vres != nil && vres.TotalRulesLoaded == 0 {
				ok = false
			}
		} else {
			probe := yara.NewFallbackEngine(cfg, nil)
			if perr := probe.LoadRules([]string{p}); perr != nil || !probe.Enabled() {
				ok = false
			}
		}
		if !ok {
			res.Invalid++
			res.DroppedNames = append(res.DroppedNames, c.name+" (unparseable)")
			continue
		}
		valid = append(valid, c)
	}
	res.Valid = len(valid)
	res.Validator = map[bool]string{true: "YARA-X strict compile", false: "fallback parse (lenient)"}[strictMode]

	// FP filtering: compile the surviving set into ONE engine and scan the
	// operator-provided clean reference directory; rules that fire there are
	// dropped (bulk feeds always contain noisy gems — the FP report card in
	// mini form).
	fired := map[string]bool{}
	if opt.BenignDir != "" && len(valid) > 0 {
		packDir := filepath.Join(tmpDir, "pack")
		if err := os.MkdirAll(packDir, 0o755); err != nil {
			return nil, err
		}
		for i, c := range valid {
			p := filepath.Join(packDir, fmt.Sprintf("%05d_%s.yar", i, sanitizeName(c.name)))
			if err := os.WriteFile(p, []byte(c.text), 0o644); err != nil {
				continue
			}
		}
		eng := yara.New(cfg, nil, false)
		// LoadRules expects FILES (directories are silently skipped) —
		// enumerate the per-rule files explicitly.
		var packFiles []string
		_ = filepath.WalkDir(packDir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(p, ".yar") {
				packFiles = append(packFiles, p)
			}
			return nil
		})
		if err := eng.LoadRules(packFiles); err == nil && eng.Enabled() {
			sc := eng.NewScanner()
			var targets []string
			_ = filepath.WalkDir(opt.BenignDir, func(p string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					targets = append(targets, p)
				}
				return nil
			})
			sort.Strings(targets)
			for _, p := range targets {
				data, rerr := os.ReadFile(p)
				if rerr != nil || len(data) == 0 {
					continue
				}
				matches, serr := sc.Scan(yara.ScanTarget{Path: p, Filename: filepath.Base(p), Data: data})
				if serr != nil {
					continue
				}
				for _, m := range matches {
					fired[m.RuleName] = true
				}
			}
		}
		var kept []candidate
		for _, c := range valid {
			if fired[c.name] {
				res.FPDropped++
				res.DroppedNames = append(res.DroppedNames, c.name+" (benign-dir hit)")
				continue
			}
			kept = append(kept, c)
		}
		valid = kept
	}

	// Deterministic order + optional cap.
	sort.Slice(valid, func(i, j int) bool { return valid[i].name < valid[j].name })
	if opt.MaxRules > 0 && len(valid) > opt.MaxRules {
		valid = valid[:opt.MaxRules]
	}

	if err := os.MkdirAll(opt.OutDir, 0o755); err != nil {
		return nil, err
	}

	var b strings.Builder
	b.WriteString("/*\n * Aether starter pack — vetted community rules.\n")
	fmt.Fprintf(&b, " * Source: %s\n", res.Source)
	fmt.Fprintf(&b, " * Generated: %s\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, " * Rules written: %d (from %d raw, %d invalid dropped, %d benign-dir FP drops)\n",
		len(valid), res.RawRules, res.Invalid, res.FPDropped)
	b.WriteString(" * Licensing: community rules carry their original licenses — review the\n")
	b.WriteString(" * source pack's LICENSE files before commercial redistribution.\n */\n\n")
	for _, c := range valid {
		b.WriteString(c.text)
		b.WriteString("\n\n")
	}
	outFile := filepath.Join(opt.OutDir, "starter-pack.yar")
	if err := os.WriteFile(outFile, []byte(b.String()), 0o644); err != nil {
		return nil, err
	}
	res.Written = len(valid)
	res.OutFile = outFile

	var a strings.Builder
	a.WriteString("# Starter Pack Attribution\n\n")
	fmt.Fprintf(&a, "- Source: %s\n", res.Source)
	fmt.Fprintf(&a, "- Generated: %s\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&a, "- Raw rules: %d | deduped: %d | invalid dropped: %d | benign-dir FP dropped: %d | written: %d\n\n",
		res.RawRules, res.Deduped, res.Invalid, res.FPDropped, res.Written)
	if len(res.DroppedNames) > 0 {
		a.WriteString("## Dropped rules\n\n")
		for _, n := range res.DroppedNames {
			a.WriteString("- " + n + "\n")
		}
	}
	res.AttributionFile = filepath.Join(opt.OutDir, "ATTRIBUTION.md")
	if err := os.WriteFile(res.AttributionFile, []byte(a.String()), 0o644); err != nil {
		return nil, err
	}

	return res, nil
}
