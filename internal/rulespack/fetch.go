package rulespack

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// fetchSource returns the raw pack bytes (zip or plain .yar) from URL or LocalFile.
func fetchSource(ctx context.Context, opt Options) ([]byte, error) {
	if opt.LocalFile != "" {
		return os.ReadFile(opt.LocalFile)
	}
	url := opt.SourceURL
	if url == "" {
		url = DefaultSourceURL
	}
	client := &http.Client{Timeout: opt.Timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download failed (offline? use --file with a local pack): %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download failed: %s returned %s", url, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

// extractRuleFiles unpacks a zip archive (or passes through a plain .yar/.yara
// file) and returns candidate rule-file contents. Zip detection is magic-based
// (PK\x03\x04) — in URL mode there is no filename to inspect.
func extractRuleFiles(raw []byte, name string) ([][]byte, error) {
	isZip := len(raw) >= 4 && bytes.Equal(raw[:4], []byte("PK\x03\x04"))
	if isZip {
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return nil, fmt.Errorf("unpacking source archive: %w", err)
		}
		var out [][]byte
		for _, zf := range zr.File {
			if zf.FileInfo().IsDir() {
				continue
			}
			lower := strings.ToLower(zf.Name)
			if !strings.HasSuffix(lower, ".yar") && !strings.HasSuffix(lower, ".yara") {
				continue
			}
			rc, err := zf.Open()
			if err != nil {
				continue
			}
			data, err := io.ReadAll(io.LimitReader(rc, 64<<20))
			_ = rc.Close()
			if err == nil && len(data) > 0 {
				out = append(out, data)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("no .yar/.yara rule files found in source archive")
		}
		return out, nil
	}
	return [][]byte{raw}, nil
}

// splitTimeout guards pathological splitter inputs (unused placeholder kept
// for symmetry with Options.Timeout semantics).
var splitTimeout = 5 * time.Minute

// splitRules splits rule-file text into individual top-level rule blocks.
// Brace depth tracking ignores // line comments, /* */ block comments and
// quoted strings so braces inside string constants do not misalign blocks.
func splitRules(text string) []string {
	var rules []string
	var buf strings.Builder
	depth := 0
	inRule := false
	inLineComment, inBlockComment, inString := false, false, false
	var strDelim byte

	flush := func() {
		trimmed := strings.TrimSpace(buf.String())
		if trimmed != "" {
			rules = append(rules, trimmed)
		}
		buf.Reset()
	}

	runes := []rune(text)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		switch {
		case inLineComment:
			buf.WriteRune(c)
			if c == '\n' {
				inLineComment = false
			}
		case inBlockComment:
			buf.WriteRune(c)
			if c == '*' && i+1 < len(runes) && runes[i+1] == '/' {
				buf.WriteRune('/')
				i++
				inBlockComment = false
			}
		case inString:
			buf.WriteRune(c)
			if c == '\\' && i+1 < len(runes) {
				buf.WriteRune(runes[i+1])
				i++
				continue
			}
			if byte(c) == strDelim {
				inString = false
			}
		case c == '/' && i+1 < len(runes) && runes[i+1] == '/':
			inLineComment = true
			buf.WriteRune(c)
		case c == '/' && i+1 < len(runes) && runes[i+1] == '*':
			inBlockComment = true
			buf.WriteRune(c)
			buf.WriteRune('*')
			i++
		case c == '"' || c == '\'':
			inString = true
			strDelim = byte(c)
			buf.WriteRune(c)
		case !inRule && (c == 'r' || c == 'R'):
			if i+4 <= len(runes) && strings.EqualFold(string(runes[i:i+4]), "rule") && i+4 < len(runes) && isSpace(runes[i+4]) {
				inRule = true
				depth = 0
				buf.Reset()
				buf.WriteString("rule")
				i += 3
				continue
			}
			buf.WriteRune(c)
		case c == '{':
			depth++
			buf.WriteRune(c)
		case c == '}':
			depth--
			buf.WriteRune(c)
			if inRule && depth == 0 {
				flush()
				inRule = false
			}
		default:
			buf.WriteRune(c)
		}
	}
	// trailing partial content outside a complete rule is discarded
	return rules
}

func isSpace(r rune) bool {
	return r == ' ' || r == '\n' || r == '\t' || r == '\r'
}
