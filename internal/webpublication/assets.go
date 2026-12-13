package webpublication

import (
	"regexp"
	"strings"
)

// Exact English Pagefind 1.6 fixture grammar and Hugo SHA-384 CSS names from the
// reviewed renderer/legacy evidence. Mutable JS/WASM/bootstrap/UI names and any
// foreign language or arbitrary prefix are deliberately outside this policy.
var hashedCSS = regexp.MustCompile(`^css/main\.min\.[0-9a-f]{96}\.css$`)
var hashedPagefind = regexp.MustCompile(`^pagefind/(?:index/en_[0-9a-f]{7}\.pf_index|fragment/en_[0-9a-f]{7}\.pf_fragment|filter/en_[0-9a-f]{7}\.pf_filter|pagefind\.en_[0-9a-f]{10}\.pf_meta)$`)

func retainedAsset(p, mime string) bool {
	return hashedCSS.MatchString(p) && mime == "text/css; charset=utf-8" || hashedPagefind.MatchString(p) && (mime == "application/octet-stream" || strings.HasSuffix(p, ".pf_filter") && mime == "application/x-gzip")
}
