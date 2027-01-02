package failures

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Every error line of the service sends a person a message. These are the only
// places that write one, each with the reason why it does not repeat while the
// bot tries the same work again. Work that is tried again belongs in the
// failure record (Ledger.Log), or is a warning if its caller reports it.
var errorLines = map[string]string{
	"internal/failures/ledger.go: (computed)":                                                                    "the failure record",
	"internal/pipeline/paid_admission.go: (computed)":                                                            "a held publication, at most once in six hours per cause",
	"internal/pipeline/unbriefed_cve.go: (computed)":                                                             "a CVE without a brief, once per realert_interval; own alert policy",
	"internal/pipeline/unbriefed_cve.go: manual publication obligation remains outstanding":                      "once per realert_interval",
	"internal/llm/prefetch.go: reportReviewHold":                                                                 "once per hold; an operator has to decide",
	"internal/publisher/object_prune.go: abortDamagedTree":                                                       "the published feed is damaged",
	"internal/publisher/publication_outbox.go: retirement rejected and dropped":                                  "once per retirement, which is dropped",
	"internal/publisher/publication_outbox.go: dropping unrestorable outbox row":                                 "once per row, which is dropped",
	"internal/publisher/segmented_release.go: brief revision rejected":                                           "once per revision, which is dropped",
	"internal/publisher/segmented_release.go: finishing restored retirement failed; row kept for the next start": "once per start",
	"internal/publisher/segmented_release.go: public markdown emission failed":                                   "once per brief; not the GCS backend",
	"internal/publisher/publisher_markdown.go: backfill segment failed":                                          "operator command",
	"internal/publisher/publisher_markdown.go: backfill: brief failed":                                           "operator command",
	"internal/publisher/publisher_markdown.go: backfill incomplete":                                              "operator command",
	"cmd/threat-bot/dependencies.go: llm smoke check failed":                                                     "once per start",
	"cmd/threat-bot/feed_freshness.go: (value)":                                                                  "the feed cannot be checked; own alert policy",
	"cmd/threat-bot/feed_freshness.go: public feed stale":                                                        "own alert policy, one incident per outage",
	"cmd/threat-bot/main.go: parseLogLevel":                                                                      "reads the configured level",
	"cmd/threat-bot/publication_lifecycle.go: restoring publish outbox failed":                                   "once per start",
	"cmd/threat-bot/publication_lifecycle.go: flushing restored publish outbox failed; the main loop will retry": "once per start",
	"cmd/threat-bot/service.go: brief production starvation":                                                     "once per starvation window",
	"cmd/threat-bot/service.go: catch-up daily digest failed":                                                    "once per missed day, which nothing tries again",
	"cmd/threat-bot/service.go: creating batch client":                                                           "stops the service",
	"cmd/threat-bot/service.go: creating fast batch client":                                                      "stops the service",
	"cmd/threat-bot/service.go: creating grounding review batch client":                                          "stops the service",
	"cmd/threat-bot/service.go: failed to build sigma index":                                                     "once per start",
	"cmd/threat-bot/service.go: failed to load digest state":                                                     "once per start",
	"cmd/threat-bot/service.go: health server failed":                                                            "stops the service",
	"cmd/threat-bot/source_health.go: source unhealthy":                                                          "once per outage of a source",
}

var loggerName = regexp.MustCompile(`(?i)^s?log(ger)?$`)

func TestErrorLinesDoNotRepeat(t *testing.T) {
	root := filepath.Join("..", "..")
	found := map[string]bool{}
	for _, dir := range []string{"cmd/threat-bot", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			name, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			for _, line := range errorLinesOf(file) {
				found[filepath.ToSlash(name)+": "+line] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for line := range found {
		if errorLines[line] == "" {
			t.Errorf("%s\n\twrites an error line, which sends a person a message. Use the failure record if the bot tries again; otherwise say here why it does not repeat.", line)
		}
	}
	for line := range errorLines {
		if !found[line] {
			t.Errorf("%s: no longer writes an error line; remove it here", line)
		}
	}
}

// errorLinesOf returns the message of each call of a logger's Error method, and
// the function of each other use of the error level.
func errorLinesOf(file *ast.File) []string {
	var lines []string
	for _, decl := range file.Decls {
		function, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		called := map[*ast.SelectorExpr]string{}
		ast.Inspect(function, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.CallExpr:
				if method, ok := n.Fun.(*ast.SelectorExpr); ok && len(n.Args) > 0 {
					called[method] = "(computed)"
					if text, ok := n.Args[0].(*ast.BasicLit); ok && text.Kind == token.STRING {
						called[method], _ = strconv.Unquote(text.Value)
					}
				}
			case *ast.SelectorExpr:
				owner := ""
				switch x := n.X.(type) {
				case *ast.Ident:
					owner = x.Name
				case *ast.SelectorExpr:
					owner = x.Sel.Name
				}
				switch {
				case n.Sel.Name == "LevelError":
					lines = append(lines, function.Name.Name)
				case n.Sel.Name == "Error" && loggerName.MatchString(owner):
					line, ok := called[n]
					if !ok {
						line = "(value)"
					}
					lines = append(lines, line)
				}
			}
			return true
		})
	}
	return lines
}
