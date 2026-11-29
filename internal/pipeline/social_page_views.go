package pipeline

import (
	"bytes"
	"io"
	"regexp"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

var socialViewCount = regexp.MustCompile(`^[0-9][0-9,]*$`)

// stripSocialViewCounter removes only the current status page's structured
// view-count UI. Unrecognized markup is preserved, including post text and
// links; a string resembling a view counter is never sufficient evidence.
func stripSocialViewCounter(page []byte, statusID string) []byte {
	z := html.NewTokenizer(bytes.NewReader(page))
	var result bytes.Buffer
	for {
		kind := z.Next()
		raw := append([]byte(nil), z.Raw()...)
		if kind == html.ErrorToken {
			if z.Err() != io.EOF {
				return page
			}
			return result.Bytes()
		}
		if kind != html.StartTagToken {
			result.Write(raw)
			continue
		}
		open := z.Token()
		if open.DataAtom != atom.A {
			result.Write(raw)
			continue
		}
		if !socialCurrentLink(open, statusID) {
			result.Write(raw)
			continue
		}
		var candidate bytes.Buffer
		candidate.Write(raw)
		depth := 1
		for depth > 0 {
			kind = z.Next()
			candidate.Write(z.Raw())
			if kind == html.ErrorToken {
				return page
			}
			if kind == html.StartTagToken && z.Token().DataAtom == atom.A {
				depth++
			} else if kind == html.EndTagToken && z.Token().DataAtom == atom.A {
				depth--
			}
		}
		if isSocialViewCounter(candidate.Bytes()) {
			result.WriteString("<span>Views</span>")
		} else {
			result.Write(candidate.Bytes())
		}
	}
}

func socialCurrentLink(t html.Token, statusID string) bool {
	attrs := make(map[string]string, len(t.Attr))
	for _, a := range t.Attr {
		attrs[a.Key] = a.Val
	}
	href := attrs["href"]
	if strings.HasPrefix(href, "/") && !strings.HasPrefix(href, "//") {
		href = "https://x.com" + href
	}
	id, _, ok := scraper.ParseXStatusURL(href)
	return ok && id == statusID && attrs["data-status"] == "active" && attrs["aria-current"] == "page"
}

func isSocialViewCounter(raw []byte) bool {
	context := &html.Node{Type: html.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := html.ParseFragment(bytes.NewReader(raw), context)
	if err != nil || len(nodes) != 1 || nodes[0].Type != html.ElementNode || nodes[0].DataAtom != atom.A {
		return false
	}
	var parts []string
	for child := nodes[0].FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.TextNode && strings.TrimSpace(child.Data) == "" {
			continue
		}
		if child.Type != html.ElementNode || child.DataAtom != atom.Div || child.FirstChild == nil || child.FirstChild != child.LastChild || child.FirstChild.Type != html.TextNode {
			return false
		}
		parts = append(parts, strings.TrimSpace(child.FirstChild.Data))
	}
	return len(parts) == 2 && socialViewCount.MatchString(parts[0]) && parts[1] == "Views"
}
