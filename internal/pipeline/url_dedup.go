package pipeline

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

var (
	trackingQueryParams = map[string]bool{
		"fbclid": true, "gclid": true, "dclid": true, "msclkid": true,
		"mc_cid": true, "mc_eid": true, "igshid": true, "ref": true,
		"ref_src": true, "source": true, "spm": true,
	}

	urlCandidateRe = regexp.MustCompile(`(?i)https?://[^\s<>"')]+`)

	// Earlier releases linked the rules of these projects to a main branch,
	// which they do not have. Both links identify the same rule.
	ruleBranchRe = regexp.MustCompile(`^(github\.com/(?:SigmaHQ/sigma|splunk/security_content)/blob)/(?:master|develop)/`)
)

func NormalizeSourceURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}

	host := strings.ToLower(u.Hostname())
	if !validSourceURLHost(host) {
		return ""
	}
	if port := u.Port(); port != "" && port != "80" && port != "443" {
		host = net.JoinHostPort(host, port)
	}

	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if decoded, err := url.PathUnescape(p); err == nil {
		p = decoded
	}
	p = path.Clean("/" + strings.TrimPrefix(p, "/"))
	if p == "/" {
		p = ""
	}

	link := ruleBranchRe.ReplaceAllString(host+p, "$1/main/")
	if query := canonicalQuery(u.Query()); query != "" {
		return link + "?" + query
	}
	return link
}

// URL identity needs syntax, not outbound-fetch policy or DNS resolution.
// Numeric scores and version strings are not hosts; full IP literals are.
func validSourceURLHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	for _, label := range labels {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) {
				return false
			}
		}
	}
	return strings.IndexFunc(labels[len(labels)-1], unicode.IsLetter) >= 0
}

func SourceURLHash(raw string) string {
	normalized := NormalizeSourceURL(raw)
	if normalized == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(normalized))
	return fmt.Sprintf("%x", sum)
}

func SourceURLHashes(values ...string) []string {
	var candidates []string
	for _, value := range values {
		candidates = append(candidates, sourceURLCandidates(value)...)
	}
	return sourceURLCandidateHashes(candidates)
}

func sourceURLCandidateHashes(candidates []string) []string {
	seen := make(map[string]bool)
	var hashes []string
	for _, candidate := range candidates {
		hash := SourceURLHash(candidate)
		if hash == "" || seen[hash] {
			continue
		}
		seen[hash] = true
		hashes = append(hashes, hash)
	}
	return hashes
}

func sourceURLCandidates(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if hasHTTPURLPrefix(raw) {
		return explicitSourceURLCandidates(raw)
	}
	if !strings.ContainsAny(raw, " \t\r\n") && strings.Contains(raw, ".") && !strings.Contains(raw, "@") {
		return []string{trimURLCandidate(raw)}
	}

	return explicitSourceURLCandidates(raw)
}

// Arbitrary metadata may contain filenames or dotted product/version values.
// Only an explicit HTTP(S) reference asserts URL intent in that context.
func explicitSourceURLCandidates(raw string) []string {
	raw = strings.TrimSpace(raw)
	// An asserted single URL may contain valid path punctuation that delimits
	// links in prose. Preserve its complete advisory identity before extraction.
	if hasHTTPURLPrefix(raw) && !strings.ContainsAny(raw, " \t\r\n") {
		return []string{trimURLCandidate(raw)}
	}
	matches := urlCandidateRe.FindAllString(raw, -1)
	out := make([]string, 0, len(matches))
	for _, match := range matches {
		out = append(out, trimURLCandidate(match))
	}
	return out
}

func hasHTTPURLPrefix(raw string) bool {
	lower := strings.ToLower(raw)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func trimURLCandidate(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), ".,;:)]}'\"")
}

func SourcePublishedDay(t time.Time) string {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	return t.UTC().Format("2006-01-02")
}

func canonicalQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	clean := url.Values{}
	for key, vals := range values {
		k := strings.ToLower(strings.TrimSpace(key))
		if k == "" || strings.HasPrefix(k, "utm_") || trackingQueryParams[k] {
			continue
		}
		sort.Strings(vals)
		for _, v := range vals {
			clean.Add(k, strings.TrimSpace(v))
		}
	}
	return clean.Encode()
}
