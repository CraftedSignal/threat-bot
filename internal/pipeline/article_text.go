package pipeline

import (
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// articleText returns the readable text of a web page: the article without the
// menus, banners and footers around it. Every model call reads only the first
// part of a source, and on vendor blogs the menus alone filled up to all of it.
// Preformatted text keeps its line breaks and indentation, and table rows stay
// on one line, because commands and indicators are quoted from them.
func articleText(page string) string {
	doc, err := html.Parse(strings.NewReader(page))
	if err != nil {
		return flatText(page)
	}
	root, found := articleRoot(doc)
	w := textWriter{dropMenus: true, inArticle: found}
	w.children(root)
	if text := w.text(); text != "" {
		return text
	}
	// A page that is all frame, such as the notice of a page that needs
	// scripts, still says so: the caller tells it from a page that is empty.
	w = textWriter{}
	w.children(doc)
	if text := w.text(); text != "" {
		return text
	}
	return pageTitle(doc)
}

// unparsed are elements whose content a tokenizer returns as one text.
var unparsed = map[atom.Atom]bool{
	atom.Script: true, atom.Style: true, atom.Title: true, atom.Noscript: true, atom.Iframe: true,
}

// flatText returns the text of a page that is nested too deep for the parser,
// with everything around its article.
func flatText(page string) string {
	w := textWriter{}
	var skipped atom.Atom
	for z := html.NewTokenizer(strings.NewReader(page)); ; {
		switch token := z.Next(); token {
		case html.ErrorToken:
			return w.text()
		case html.TextToken:
			if skipped == 0 {
				w.write(string(z.Text()))
			}
		case html.StartTagToken, html.EndTagToken:
			name, _ := z.TagName()
			switch tag := atom.Lookup(name); {
			case token == html.EndTagToken && tag == skipped:
				skipped = 0
			case token == html.StartTagToken && unparsed[tag]:
				skipped = tag
			case blockElements[tag] || tag == atom.Br || tag == atom.Li:
				w.newline()
			}
		}
	}
}

func pageTitle(n *html.Node) string {
	if n.DataAtom == atom.Title && n.FirstChild != nil {
		return strings.TrimSpace(n.FirstChild.Data)
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if title := pageTitle(c); title != "" {
			return title
		}
	}
	return ""
}

// notText are elements whose content is not text of the page.
var notText = map[atom.Atom]bool{
	atom.Script: true, atom.Style: true, atom.Template: true, atom.Head: true,
	atom.Svg: true, atom.Iframe: true, atom.Object: true, atom.Canvas: true,
}

// notArticle are elements that hold text beside the article.
var notArticle = map[atom.Atom]bool{
	atom.Noscript: true, atom.Button: true, atom.Select: true, atom.Nav: true, atom.Footer: true, atom.Aside: true,
}

var notArticleRoles = map[string]bool{
	"navigation": true, "banner": true, "contentinfo": true, "complementary": true, "search": true, "menu": true, "menubar": true,
}

// aroundArticle reports an element that frames the page instead of belonging
// to its article. Collapsed parts are kept: indicator lists often are.
func aroundArticle(n *html.Node, inArticle bool) bool {
	return notArticle[n.DataAtom] || notArticleRoles[strings.ToLower(attribute(n, "role"))] || n.DataAtom == atom.Header && !inArticle
}

func attribute(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}

// isArticleElement reports an element that marks the article of its page. Blogs
// mark each comment as an article, too.
func isArticleElement(n *html.Node) bool {
	return n.DataAtom == atom.Main || strings.EqualFold(attribute(n, "role"), "main") ||
		n.DataAtom == atom.Article && !commentRe.MatchString(attribute(n, "class")+" "+attribute(n, "id"))
}

// commentRe matches names such as comment-body, and not comments-open.
var commentRe = regexp.MustCompile(`(?i)\bcomment\b`)

// addressRe matches IP addresses and names that are defanged.
var addressRe = regexp.MustCompile(`(?i)\b\d{1,3}(?:\[?\.\]?\d{1,3}){3}\b|\[\.\]|\bhxxps?:`)

// namesEvidence reports text that no menu holds.
func namesEvidence(text string) bool {
	return informationalHashRe.MatchString(text) || addressRe.MatchString(text)
}

// articleRoot finds the element that holds the article: the innermost article
// or main element with nearly all the prose any of them has, and with all its
// tables, commands and indicators, which can stand beside the report. found is
// false, and root the whole page, when that is less than half of the page's
// prose.
func articleRoot(doc *html.Node) (root *html.Node, found bool) {
	// content is the length of the text outside links and the amount of evidence.
	type content struct{ prose, evidence int }
	parts := map[*html.Node]content{}
	var candidates []*html.Node
	var measure func(n *html.Node, inArticle, inLink bool) content
	measure = func(n *html.Node, inArticle, inLink bool) (total content) {
		if n.Type == html.TextNode {
			if !inLink {
				total.prose = len(strings.TrimSpace(n.Data))
			}
			if namesEvidence(n.Data) {
				total.evidence = 1
			}
			return total
		}
		if n.Type == html.ElementNode && (notText[n.DataAtom] || aroundArticle(n, inArticle)) {
			return total
		}
		if n.DataAtom == atom.Table || n.DataAtom == atom.Pre {
			total.evidence = 1
		}
		candidate := n.Type == html.ElementNode && isArticleElement(n)
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			part := measure(c, inArticle || candidate, inLink || n.DataAtom == atom.A)
			total.prose += part.prose
			total.evidence += part.evidence
		}
		if candidate {
			parts[n] = total
			candidates = append(candidates, n) // inner elements come first
		}
		return total
	}
	all, most := measure(doc, false, false), content{}
	for _, n := range candidates {
		most = content{max(most.prose, parts[n].prose), max(most.evidence, parts[n].evidence)}
	}
	if most.prose*2 < all.prose || most.prose == 0 {
		return doc, false
	}
	for _, n := range candidates {
		if parts[n].prose*10 >= most.prose*9 && parts[n].evidence == most.evidence {
			return n, true
		}
	}
	return doc, false
}

var blockElements = map[atom.Atom]bool{
	atom.Address: true, atom.Article: true, atom.Blockquote: true, atom.Body: true, atom.Dd: true, atom.Details: true, atom.Div: true,
	atom.Dl: true, atom.Dt: true, atom.Fieldset: true, atom.Figcaption: true, atom.Figure: true, atom.Form: true,
	atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true, atom.H5: true, atom.H6: true, atom.Header: true, atom.Hr: true,
	atom.Main: true, atom.Ol: true, atom.P: true, atom.Section: true, atom.Summary: true,
	atom.Table: true, atom.Tr: true, atom.Ul: true,
}

// paragraphElements are set apart by a blank line.
var paragraphElements = map[atom.Atom]bool{
	atom.Blockquote: true, atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true, atom.H5: true, atom.H6: true,
	atom.P: true, atom.Table: true,
}

// textWriter renders HTML as text with one line per block and a blank line
// around paragraphs.
type textWriter struct {
	out strings.Builder
	// dropMenus leaves out what frames the article; inArticle says that the
	// page marks where its article is, so that lists of links and the header
	// in it belong to it.
	dropMenus, inArticle bool
	preformatted         bool
	inCell               bool
	bullet               bool // a list item has begun and has no text yet
	blank                bool // a blank line is due before the next text
	space                bool // white space seen since the last text
	lineHasText          bool
}

func (w *textWriter) text() string {
	return strings.TrimSpace(blankLinesRe.ReplaceAllString(w.out.String(), "\n\n"))
}

var blankLinesRe = regexp.MustCompile(`\n[ \t]*\n(?:[ \t]*\n)+`)

func (w *textWriter) children(n *html.Node) {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		w.node(c)
	}
}

func (w *textWriter) node(n *html.Node) {
	if n.Type == html.TextNode {
		w.write(n.Data)
		return
	}
	if n.Type != html.ElementNode {
		w.children(n)
		return
	}
	if notText[n.DataAtom] || w.dropMenus && (aroundArticle(n, w.inArticle) || !w.inArticle && isLinkList(n)) {
		return
	}
	switch n.DataAtom {
	case atom.Br:
		w.newline()
	case atom.Pre:
		w.paragraph()
		before := w.preformatted
		w.preformatted = true
		w.children(n)
		w.preformatted = before
		w.paragraph()
	case atom.Td, atom.Th:
		if w.lineHasText {
			w.out.WriteString(" |")
			w.space = true
		}
		before := w.inCell
		w.inCell = true
		w.children(n)
		w.inCell = before
	case atom.Li:
		w.newline()
		w.bullet = !w.inCell
		w.children(n)
		w.newline()
		w.bullet = false
	default:
		separate := func() {}
		if paragraphElements[n.DataAtom] && !w.bullet {
			separate = w.paragraph
		} else if blockElements[n.DataAtom] {
			separate = w.newline
		}
		separate()
		w.children(n)
		separate()
	}
}

// newline ends the current line, if it has text.
func (w *textWriter) newline() {
	if w.inCell && !w.preformatted {
		w.space = true
		return
	}
	if w.lineHasText {
		w.out.WriteByte('\n')
	}
	w.space, w.lineHasText = false, false
}

func (w *textWriter) paragraph() {
	w.newline()
	w.blank = !w.inCell
}

// startText writes what is due before the first text of a line.
func (w *textWriter) startText() {
	if w.lineHasText {
		return
	}
	if w.blank && w.out.Len() > 0 {
		w.out.WriteByte('\n')
	}
	if w.bullet {
		w.out.WriteString("- ")
	}
	w.blank, w.bullet, w.lineHasText = false, false, true
}

// invisible characters are put into words to let browsers break them; inside
// an indicator or a command they change its value.
var invisible = strings.NewReplacer("\u200b", "", "\u200c", "", "\u200d", "", "\u2060", "", "\ufeff", "", "\u00ad", "", "\u00a0", " ", "\r\n", "\n")

func (w *textWriter) write(text string) {
	text = invisible.Replace(text)
	if w.preformatted {
		if text != "" {
			w.startText()
			w.out.WriteString(text)
		}
		return
	}
	for _, r := range text {
		if unicode.IsSpace(r) {
			w.space = true
			continue
		}
		if w.space && w.lineHasText {
			w.out.WriteByte(' ')
		}
		w.startText()
		w.out.WriteRune(r)
		w.space = false
	}
}

// isLinkList reports a list whose text is all links, as menus are. A list
// that names CVEs or indicators is evidence.
func isLinkList(n *html.Node) bool {
	if n.DataAtom != atom.Ul && n.DataAtom != atom.Ol {
		return false
	}
	linked, plain := 0, 0
	evidence := false
	var walk func(n *html.Node, inLink bool)
	walk = func(n *html.Node, inLink bool) {
		if n.Type == html.TextNode {
			size := len(strings.TrimSpace(n.Data))
			if inLink {
				linked += size
			} else {
				plain += size
			}
			evidence = evidence || sourceCVEPattern.MatchString(n.Data) || namesEvidence(n.Data)
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, inLink || n.DataAtom == atom.A)
		}
	}
	walk(n, false)
	return !evidence && linked > 4*plain
}
