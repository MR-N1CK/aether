package scanner_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"aether/internal/config"
	"aether/internal/events"
	"aether/internal/modules"
	"aether/internal/report"
	"aether/internal/scanner"
	"aether/internal/yara"
)

func TestFinalResultCorrelatesBeforeGroupingAndMatchesJSON(t *testing.T) {
	root := t.TempDir()
	paths := []string{filepath.Join(root, "one.bin"), filepath.Join(root, "two.bin"), filepath.Join(root, "three.bin")}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("synthetic benign bytes "+filepath.Base(path)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	jsonPath := filepath.Join(t.TempDir(), "final.ndjson")
	rep, err := report.NewConcurrentReporter(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rep.Close()

	bus := events.NewEventBus()
	defer bus.Close()
	sub := bus.Subscribe()
	defer sub.Close()
	finishedCh := make(chan events.ScanFinished, 1)
	go func() {
		for ev := range sub.Events() {
			if finished, ok := ev.(events.ScanFinished); ok {
				finishedCh <- finished
				return
			}
		}
	}()

	processFinding := report.NewFinding("process", report.SeverityWarning, "/one.bin", "runtime anomaly", "Process_Runtime_Anomaly")
	processFinding.Metadata["pid"] = 7331
	engine := &mockCorroborationYaraEngine{ruleMatches: []yara.RuleMatch{{
		RuleName: "Linux_Malware_Botnet_Framework_Strings", Severity: report.SeverityWarning, Score: 60,
		Confidence: "medium", Metadata: map[string]interface{}{"evidence_strength": "contextual"},
	}}}
	cfg := config.NewDefaultConfig()
	cfg.Scan.Root, cfg.Scan.Paths, cfg.Scan.ExplicitPaths, cfg.Scan.Threads = root, []string{root}, true, 1
	cfg.Scan.HTMLOut = filepath.Join(t.TempDir(), "report.html")
	cfg.Scan.BaselineOut = filepath.Join(t.TempDir(), "baseline.json")
	sc := scanner.NewScanner(cfg, bus, rep, nil, scanner.WithModules([]modules.Module{&fakeModule{name: "synthetic-runtime", findings: []report.Finding{processFinding}}}), scanner.WithYARAEngine(engine))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sc.Run(ctx); err != nil {
		t.Fatal(err)
	}

	var finished events.ScanFinished
	select {
	case finished = <-finishedCh:
	case <-ctx.Done():
		t.Fatal("scan completion did not arrive")
	}
	filesystemAlerts := 0
	groupedWarnings := 0
	for _, f := range finished.Findings {
		if f.Module == "filesystem" && f.Severity == report.SeverityAlert && f.Count == 1 {
			filesystemAlerts++
			if f.Path != "/one.bin" || f.EvidenceRecord == nil || len(f.EvidenceRecord.CorroborationDetails) == 0 {
				t.Fatalf("correlation evidence was not retained in final finding: %+v", f)
			}
		}
		if f.Module == "filesystem" && f.Severity == report.SeverityWarning && f.Count == 2 {
			groupedWarnings++
			if len(f.Members) != 2 || f.Members[0].Hashes["SHA256"] == f.Members[1].Hashes["SHA256"] {
				t.Fatal("group discarded distinct file hashes")
			}
		}
	}
	if filesystemAlerts != 1 || groupedWarnings != 1 {
		t.Fatalf("expected one correlated file and two post-correlation grouped files; got %+v", finished.Findings)
	}
	if len(rep.Findings()) != len(finished.Findings) {
		t.Fatalf("reporter has %d findings; completion event has %d", len(rep.Findings()), len(finished.Findings))
	}
	file, err := os.Open(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var jsonFindings []report.Finding
	decoder := json.NewDecoder(file)
	for {
		var finding report.Finding
		if err := decoder.Decode(&finding); err != nil {
			if err == io.EOF {
				break
			}
			t.Fatal(err)
		}
		jsonFindings = append(jsonFindings, finding)
	}
	if len(jsonFindings) != len(finished.Findings) {
		t.Fatalf("JSON has %d findings; completion event has %d", len(jsonFindings), len(finished.Findings))
	}
	for i := range jsonFindings {
		if jsonFindings[i].Path != finished.Findings[i].Path || jsonFindings[i].Severity != finished.Findings[i].Severity || jsonFindings[i].Count != finished.Findings[i].Count {
			t.Fatalf("JSON finding %d disagrees with completion event: %+v vs %+v", i, jsonFindings[i], finished.Findings[i])
		}
	}
	html, err := os.ReadFile(cfg.Scan.HTMLOut)
	if err != nil {
		t.Fatal(err)
	}
	payload := regexp.MustCompile(`(?s)<script id="aether-data"[^>]*>(.*?)</script>`).FindSubmatch(html)
	if len(payload) != 2 {
		t.Fatal("HTML report data missing at completion")
	}
	var htmlData struct {
		Findings []report.Finding `json:"findings"`
	}
	if err := json.Unmarshal(payload[1], &htmlData); err != nil {
		t.Fatal(err)
	}
	if len(htmlData.Findings) != len(finished.Findings) {
		t.Fatal("HTML finding count differs from canonical output")
	}
	for i, finding := range htmlData.Findings {
		if finding.Severity != finished.Findings[i].Severity || finding.Path != finished.Findings[i].Path || len(finding.Members) != len(finished.Findings[i].Members) {
			t.Fatal("HTML evidence differs from canonical output")
		}
	}
	baseline, err := scanner.LoadBaseline(cfg.Scan.BaselineOut)
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline.Entries) != 4 {
		t.Fatalf("baseline must retain three file entries and one process entry, got %+v", baseline.Entries)
	}
	for _, entry := range baseline.Entries {
		if entry.Path == "/" {
			t.Fatal("baseline lost concrete file paths to grouping")
		}
		if entry.Rule == "Linux_Malware_Botnet_Framework_Strings" && entry.SHA256 == "" {
			t.Fatal("baseline lost member hash")
		}
	}
}

type failingFinalizer struct{ report.Reporter }

func (f *failingFinalizer) Finalize(_ []report.Finding) error {
	return errors.New("synthetic output failure")
}

func TestRequiredOutputFailureCannotAnnounceCompletion(t *testing.T) {
	for _, kind := range []string{"json", "html", "baseline"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			cfg := config.NewDefaultConfig()
			cfg.Scan.Root, cfg.Scan.Paths, cfg.Scan.ExplicitPaths, cfg.Scan.Threads = root, []string{root}, true, 1
			rep, _ := report.NewConcurrentReporter("")
			defer rep.Close()
			var sink report.Reporter = rep
			switch kind {
			case "json":
				sink = &failingFinalizer{Reporter: rep}
			case "html":
				cfg.Scan.HTMLOut = t.TempDir()
			case "baseline":
				cfg.Scan.BaselineOut = t.TempDir()
			}
			bus := events.NewEventBus()
			defer bus.Close()
			sub := bus.Subscribe()
			defer sub.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			sc := scanner.NewScanner(cfg, bus, sink, nil, scanner.WithModules(nil))
			if err := sc.Run(ctx); err == nil {
				t.Fatal("required report failure returned success")
			}
			for {
				select {
				case event := <-sub.Events():
					if _, ok := event.(events.ScanFinished); ok {
						t.Fatal("failed output announced completion")
					}
					if errEvent, ok := event.(events.Error); ok && errEvent.IsFatal {
						return
					}
				case <-ctx.Done():
					t.Fatal("no terminal error event")
				}
			}
		})
	}
}

func TestCancelledScanCannotPublishCompletedReport(t *testing.T) {
	root := t.TempDir()
	cfg := config.NewDefaultConfig()
	cfg.Scan.Root, cfg.Scan.Paths, cfg.Scan.ExplicitPaths = root, []string{root}, true
	cfg.Scan.HTMLOut = filepath.Join(t.TempDir(), "cancelled.html")
	bus := events.NewEventBus()
	defer bus.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sc := scanner.NewScanner(cfg, bus, nil, nil, scanner.WithModules(nil))
	if err := sc.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled scan returned %v", err)
	}
	if _, err := os.Stat(cfg.Scan.HTMLOut); !os.IsNotExist(err) {
		t.Fatal("cancelled scan wrote a completed HTML report")
	}
}

func TestArchiveBudgetGapAppearsInProductionCoverage(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "bundle.zip"), buildTestZip(map[string]string{"large.txt": strings.Repeat("A", 1<<20)}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.NewDefaultConfig()
	cfg.Scan.Root, cfg.Scan.Paths, cfg.Scan.ExplicitPaths, cfg.Scan.Threads = root, []string{root}, true, 1
	cfg.Scan.MemoryBudgetBytes = 128 << 10
	bus := events.NewEventBus()
	defer bus.Close()
	sub := bus.Subscribe()
	defer sub.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := scanner.NewScanner(cfg, bus, nil, nil, scanner.WithModules(nil)).Run(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		select {
		case event := <-sub.Events():
			if finished, ok := event.(events.ScanFinished); ok {
				if !finished.Partial || finished.Coverage.ArchiveIncomplete != 1 {
					t.Fatalf("archive gap disappeared: %+v", finished.Coverage)
				}
				return
			}
		case <-ctx.Done():
			t.Fatal("archive budget allocation deadlocked")
		}
	}
}
