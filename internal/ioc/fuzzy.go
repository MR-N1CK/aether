package ioc

import (
	"bufio"
	"io"
	"strings"
)

// FuzzyRule is a TLSH fuzzy-hash baseline entry.
type FuzzyRule struct {
	Hash string
	Name string
}

// ParseFuzzyBaseline parses a TLSH baseline file formatted as:
//
//	<TLSH hash> # <artifact name>
//
// Lines without a name use the hash itself as the label. Invalid-looking
// hashes are skipped lazily at match time (ParseStringToTlsh rejects them).
func ParseFuzzyBaseline(r io.Reader, filename string) ([]FuzzyRule, error) {
	scanner := bufio.NewScanner(r)
	var rules []FuzzyRule

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "#", 2)
		hash := strings.TrimSpace(parts[0])
		if hash == "" {
			continue
		}
		name := hash
		if len(parts) > 1 && strings.TrimSpace(parts[1]) != "" {
			name = strings.TrimSpace(parts[1])
		}
		rules = append(rules, FuzzyRule{Hash: hash, Name: name})
	}

	return rules, scanner.Err()
}
