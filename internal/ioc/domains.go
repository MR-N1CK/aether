package ioc

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// DomainRule is a registered domain indicator for content matching.
type DomainRule struct {
	Domain     string // lowercase, no trailing dot
	Comment    string
	Confidence string // "medium" | "high"
	Source     string
}

// ParseDomainFile parses plain-text domain IOC files formatted as:
//
//	<domain> # comment [confidence=high]
//
// Mirrors ParseIPFile. Domains are lowercased; a leading wildcard ("*.") is
// normalized away — suffix matching already covers subdomains.
func ParseDomainFile(r io.Reader, filename string) ([]DomainRule, error) {
	scanner := bufio.NewScanner(r)
	var rules []DomainRule
	seen := make(map[string]struct{})

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, "#", 2)
		target := strings.TrimSpace(parts[0])
		if target == "" {
			continue
		}
		target = strings.TrimPrefix(target, "*.")
		target = strings.ToLower(strings.TrimSuffix(target, "."))

		// Bare sanity gate: a registrable domain needs at least one dot, no
		// spaces/slashes, and an alphabetic TLD (rejects bare IP literals —
		// those belong in .ips files). This is not full FQDN validation; bad
		// lines simply never match content.
		if !strings.Contains(target, ".") || strings.ContainsAny(target, " /\\") {
			continue
		}
		lastLabel := target[strings.LastIndexByte(target, '.')+1:]
		alphaTLD := false
		for i := 0; i < len(lastLabel); i++ {
			c := lastLabel[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				alphaTLD = true
				break
			}
		}
		if !alphaTLD {
			continue
		}
		if _, dup := seen[target]; dup {
			continue
		}
		seen[target] = struct{}{}

		var comment string
		if len(parts) > 1 {
			comment = strings.TrimSpace(parts[1])
		}
		confidence := "medium"
		lowerComment := strings.ToLower(comment)
		if strings.Contains(lowerComment, "confidence=high") || strings.Contains(lowerComment, "confidence:high") {
			confidence = "high"
		}

		rules = append(rules, DomainRule{
			Domain:     target,
			Comment:    comment,
			Confidence: confidence,
			Source:     filename,
		})
	}

	return rules, scanner.Err()
}

// MatchDomainAt reports whether data contains the domain as a dot-boundary
// match: "evil.com" matches "http://sub.evil.com/x" (a preceding dot means
// subdomain-of) and matches bare "evil.com", but not "notevil.comx" where the
// match would extend a longer domain token. haystack must already be lowercase.
func MatchDomainAt(haystack []byte, domain string, start int) bool {
	d := []byte(domain)
	for pos := start; pos+len(d) <= len(haystack); {
		idx := indexBytes(haystack[pos:], d)
		if idx < 0 {
			return false
		}
		abs := pos + idx
		beforeOK := abs == 0 || haystack[abs-1] == '.' || !isDomainByte(haystack[abs-1])
		after := abs + len(d)
		afterOK := after >= len(haystack) || !isDomainByte(haystack[after])
		if beforeOK && afterOK {
			return true
		}
		pos = abs + 1
	}
	return false
}

// isDomainByte reports whether c can appear inside a longer domain token
// (letters, digits, hyphen, dot, and common URL-adjacent characters that do
// NOT terminate a hostname match conservatively — only alnum, '-', and '.'
// extend a domain).
func isDomainByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
}

func indexBytes(haystack, needle []byte) int {
	n := len(needle)
	if n == 0 || n > len(haystack) {
		return -1
	}
	for i := 0; i+n <= len(haystack); i++ {
		if haystack[i] == needle[0] && string(haystack[i:i+n]) == string(needle) {
			return i
		}
	}
	return -1
}

// DomainMatchResult renders the human-facing reason for a domain content hit.
func domainMatchReason(domain, comment string) string {
	if comment != "" {
		return fmt.Sprintf("Script content references known-malicious domain %q (%s)", domain, comment)
	}
	return fmt.Sprintf("Script content references known-malicious domain %q", domain)
}
