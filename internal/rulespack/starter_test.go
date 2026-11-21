package rulespack

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aether/internal/config"
)

func TestSplitRules_Basic(t *testing.T) {
	src := `
rule first_rule {
	condition: true
}

rule second_rule : tag1 {
	strings:
		$a = "hello"
	condition:
		$a
}
`
	rules := splitRules(src)
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules, got %d: %v", len(rules), rules)
	}
	if ruleName(rules[0]) != "first_rule" || ruleName(rules[1]) != "second_rule" {
		t.Errorf("unexpected rule names: %q / %q", ruleName(rules[0]), ruleName(rules[1]))
	}
}

func TestSplitRules_HexStringBraces(t *testing.T) {
	// Hex strings contain balanced braces inside the rule body.
	src := `rule hex_rule {
	strings:
		$h = { AA BB CC DD EE FF }
	condition:
		$h
}`
	rules := splitRules(src)
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rules))
	}
	if !strings.Contains(rules[0], "AA BB") {
		t.Errorf("hex string content lost: %s", rules[0])
	}
}

func TestSplitRules_CommentBraces(t *testing.T) {
	// Comments containing unbalanced braces must not misalign blocks.
	src := `// leading comment with a { brace
/* block comment with } brace */
rule commented_rule {
	condition: true
}`
	rules := splitRules(src)
	if len(rules) != 1 || ruleName(rules[0]) != "commented_rule" {
		t.Fatalf("expected 1 clean rule, got: %v", rules)
	}
}

func TestSplitRules_QuotedBraces(t *testing.T) {
	src := `rule quoted_rule {
	strings:
		$s = "weird { string"
	condition:
		$s
}`
	rules := splitRules(src)
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule (quoted brace preserved), got %d", len(rules))
	}
	if !strings.Contains(rules[0], "weird { string") {
		t.Errorf("quoted content lost: %s", rules[0])
	}
}

func TestRuleName_SkipTags(t *testing.T) {
	src := `rule tagged : tagA tagB {
	condition: true
}`
	rules := splitRules(src)
	if got := ruleName(rules[0]); got != "tagged" {
		t.Errorf("expected rule name 'tagged', got %q", got)
	}
}

func buildZip(t *testing.T, members map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range members {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBuild_LocalFileWithFPFilter(t *testing.T) {
	cfg := config.NewDefaultConfig()

	// rule_bad fires on the benign reference file; rule_good never does.
	zipData := buildZip(t, map[string]string{
		"junk.txt": "not a rule file, must be skipped",
		"bad.yar":  "rule fp_rule {\n\tcondition: true\n}\n",
		"good.yar": "rule clean_rule {\n\tcondition: false\n}\n",
		"dup.yar":  "rule clean_rule {\n\tcondition: false\n}\n",
	})

	benignDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(benignDir, "clean.txt"), []byte("totally benign reference content\n"), 0644); err != nil {
		t.Fatal(err)
	}

	pack := filepath.Join(t.TempDir(), "pack.zip")
	if err := os.WriteFile(pack, zipData, 0644); err != nil {
		t.Fatal(err)
	}

	out := t.TempDir()
	res, err := Build(context.Background(), cfg, Options{
		LocalFile: pack,
		OutDir:    out,
		BenignDir: benignDir,
	})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	if res.RawRules != 3 {
		t.Errorf("expected 4 raw rule blocks (incl. duplicate), got %d", res.RawRules)
	}
	if res.Deduped != 2 {
		t.Errorf("expected 3 after dedupe, got %d", res.Deduped)
	}
	if res.Written+res.Invalid+res.FPDropped != res.Deduped {
		t.Errorf("pipeline accounting mismatch: written=%d invalid=%d fpdropped=%d deduped=%d",
			res.Written, res.Invalid, res.FPDropped, res.Deduped)
	}
	if res.FPDropped != 1 {
		t.Errorf("expected 1 benign-dir FP drop (fp_rule), got %d", res.FPDropped)
	}
	if res.Written != 1 {
		t.Fatalf("expected exactly 1 written rule, got %d", res.Written)
	}
	content, err := os.ReadFile(res.OutFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "clean_rule") || strings.Contains(string(content), "fp_rule") {
		t.Errorf("pack content wrong: %s", string(content))
	}
	if _, err := os.Stat(res.AttributionFile); err != nil {
		t.Errorf("attribution manifest missing: %v", err)
	}
}

func TestBuild_MissingOut(t *testing.T) {
	if _, err := Build(context.Background(), config.NewDefaultConfig(), Options{LocalFile: "x"}); err == nil {
		t.Fatal("expected error for missing --out")
	}
}

func writeTmp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), sanitizeName(name)+".yar")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}
