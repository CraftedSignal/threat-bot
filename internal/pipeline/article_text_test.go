package pipeline

import (
	"strings"
	"testing"
)

const menu = `<ul><li><a href="/a">Products</a></li><li><a href="/b">Managed EDR: detect and respond around the clock</a></li><li><a href="/c">Pricing</a></li></ul>`

func TestArticleText(t *testing.T) {
	tests := []struct {
		name         string
		page         string
		want         []string // in this order
		mustNotShare []string
	}{
		{
			name: "article in main, menus around it",
			page: `<html><head><title>T</title><style>.a{}</style></head><body>
<header><nav>` + menu + `</nav></header>
<div role="navigation">` + menu + `</div>
<main><header><h1>Halo exploited</h1></header>
<p>The attacker ran a command.</p>
<aside><p>Subscribe to our newsletter today and never miss a post again.</p></aside>
<p>It spawned &quot;cmd.exe&quot; &amp; left.</p></main>
<footer><p>Copyright Example, all rights reserved, terms and privacy.</p></footer></body></html>`,
			want:         []string{"Halo exploited\n", "The attacker ran a command.\n", `It spawned "cmd.exe" & left.`},
			mustNotShare: []string{"Products", "Managed EDR", "Subscribe", "Copyright", ".a{}"},
		},
		{
			name: "the long article wins over teaser articles",
			page: `<body><main><article><h3>Other story</h3><p>A teaser of another story.</p></article>
<article><h1>Real story</h1><p>` + strings.Repeat("The intruder moved laterally. ", 40) + `</p></article>
<article><p>Yet another teaser.</p></article></main></body>`,
			want:         []string{"Real story", "The intruder moved laterally."},
			mustNotShare: []string{"Other story", "another teaser"},
		},
		{
			// Without any text the source would count as unavailable and wait.
			name:         "page that scripts fill: its title",
			page:         `<html><head><title>CVE-2099-1 Detail</title></head><body><app-root></app-root><script>load()</script></body></html>`,
			want:         []string{"CVE-2099-1 Detail"},
			mustNotShare: []string{"load()"},
		},
		{
			name: "text outside a small main is kept",
			page: `<body><main><h1>Short</h1></main><div><p>` + strings.Repeat("The report continues here. ", 40) + `</p></div></body>`,
			want: []string{"Short", "The report continues here."},
		},
		{
			name: "no main element: lists of links go, prose stays",
			page: `<body><div>` + menu + `</div><div><h1>Wiper</h1><p>The wiper overwrites the boot loader.</p>
<ul><li>drops <code>C:\Windows\Temp\a.sys</code></li><li>see <a href="/x">the appendix</a> for more details on this step</li></ul></div></body>`,
			want:         []string{"Wiper", "The wiper overwrites the boot loader.", `drops C:\Windows\Temp\a.sys`, "see the appendix for more details"},
			mustNotShare: []string{"Products", "Pricing"},
		},
		{
			name: "commands and tables stay exact",
			page: "<body><main><p>Commands:</p><pre><code>reg add \"HKCU\\Software\\Run\" /v x\n  schtasks /create &lt;name&gt;</code></pre>" +
				`<table><tr><th>Type</th><th>Value</th></tr><tr><td>SHA256</td><td>abc123</td></tr><tr><td>Domain</td><td>evil[.]test</td></tr></table></main></body>`,
			want: []string{"Commands:\n", "reg add \"HKCU\\Software\\Run\" /v x\n  schtasks /create <name>", "Type | Value\n", "SHA256 | abc123\n", "Domain | evil[.]test"},
		},
		{
			name: "inline markup does not split words",
			page: `<body><main><p>The <b>Secret</b><i>Blizzard</i> group used <a href="/w">ShadowWraith</a>, a loader.<br>Second line.</p></main></body>`,
			want: []string{"The SecretBlizzard group used ShadowWraith, a loader.\nSecond line."},
		},
		{
			name:         "a cut-off script is not text",
			page:         `<body><main><p>Before the cut.</p></main><script>self.push("` + strings.Repeat("junk ", 200),
			want:         []string{"Before the cut."},
			mustNotShare: []string{"junk"},
		},
		{
			name:         "collapsed sections are kept, controls are not",
			page:         `<body><main><p>Indicators:</p><button>Show all</button><div hidden><p>evil[.]test</p></div><div style="display:none">198.51.100.7</div><noscript>Enable JavaScript</noscript></main></body>`,
			want:         []string{"Indicators:", "evil[.]test", "198.51.100.7"},
			mustNotShare: []string{"Show all", "Enable"},
		},
		{
			name: "a list of links that names CVEs is evidence",
			page: `<body><p>Affected:</p><ul><li><a href="/1">CVE-2026-1111</a></li><li><a href="/2">CVE-2026-2222</a></li><li><a href="/3">CVE-2026-3333</a></li></ul></body>`,
			want: []string{"Affected:", "CVE-2026-1111", "CVE-2026-2222", "CVE-2026-3333"},
		},
		{
			name: "invisible characters inside values go",
			page: "<body><main><p>evil\u200b[.]te\u00adst&nbsp;run&#8203;dll32</p></main></body>",
			want: []string{"evil[.]test rundll32"},
		},
		{
			name: "a summary beside the article is kept",
			page: `<body><main><div><p>` + strings.Repeat("Key takeaway of the report. ", 15) + `</p></div><article><p>` + strings.Repeat("The report in detail follows. ", 40) + `</p></article></main></body>`,
			want: []string{"Key takeaway of the report.", "The report in detail follows."},
		},
		{
			name: "indicators beside the article are kept",
			page: `<body><main><article><h1>Report</h1><p>` + strings.Repeat("The intruder moved laterally. ", 40) + `</p></article>
<section><h2>Indicators</h2><table><tr><td>C2</td><td>evil.test</td></tr></table></section></main></body>`,
			want: []string{"Report", "The intruder moved laterally.", "Indicators", "C2 | evil.test"},
		},
		{
			// Hashes often link to a page about the file.
			name: "linked indicators beside the article are kept",
			page: `<body><main><article><p>` + strings.Repeat("The intruder moved laterally. ", 40) + `</p></article>
<section><h2>Hashes</h2><ul><li><a href="/f">44d88612fea8a8f36de82e1278abb02f</a></li></ul></section></main></body>`,
			want: []string{"The intruder moved laterally.", "44d88612fea8a8f36de82e1278abb02f"},
		},
		{
			name: "a list of linked indicators is evidence",
			page: `<body><p>Seen:</p><ul><li><a href="/f">44d88612fea8a8f36de82e1278abb02f</a></li></ul><ul><li><a href="/a">198.51.100[.]7</a></li></ul><ul><li><a href="/d">evil[.]test</a></li></ul></body>`,
			want: []string{"Seen:", "44d88612fea8a8f36de82e1278abb02f", "198.51.100[.]7", "evil[.]test"},
		},
		{
			name: "other stories beside the article stay out",
			page: `<body><main><article><p>` + strings.Repeat("The intruder moved laterally. ", 40) + `</p></article>
<section><h2>Related</h2><ul><li><a href="/2">CVE-2026-2222 exploited in Another Product</a></li></ul><p>A wiper in the north.</p></section></main></body>`,
			want:         []string{"The intruder moved laterally."},
			mustNotShare: []string{"CVE-2026-2222", "A wiper in the north."},
		},
		{
			name: "a long comment is not the article",
			page: `<body><div class="post"><p>` + strings.Repeat("The report says this. ", 20) + `</p></div><div><article id="div-comment-7" class="comment-body"><p>` + strings.Repeat("I do not believe it. ", 60) + `</p></article></div></body>`,
			want: []string{"The report says this."},
		},
		{
			name:         "an article that is open for comments",
			page:         `<body><div><p>` + strings.Repeat("Another story. ", 20) + `</p></div><article class="post comments-open"><p>` + strings.Repeat("The report says this. ", 40) + `</p></article></body>`,
			want:         []string{"The report says this."},
			mustNotShare: []string{"Another story."},
		},
		{
			name:         "nested too deep for the parser",
			page:         `<html><head><title>T</title></head><body>` + strings.Repeat("<div>", 600) + `<p>Deep &amp; down.</p><p>evil[.]test</p><script>run()</script><noscript><img src="x"></noscript>`,
			want:         []string{"Deep & down.\n", "evil[.]test"},
			mustNotShare: []string{"run()", "<"},
		},
		{
			name:         "list items stay together, empty ones go",
			page:         "<body><main><p>Steps:</p><ul><li> <svg></svg> </li><li><p>First.</p></li>\n<li>Second.<ul><li>Detail.</li></ul></li></ul><p>End.</p></main></body>",
			want:         []string{"Steps:\n", "- First.\n- Second.\n- Detail.\n", "End."},
			mustNotShare: []string{"- \n", "-\n", "Steps:\n\n\n"},
		},
		{
			name:         "a page that needs scripts yields its notice",
			page:         `<html><head><title>Guide</title></head><body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div><script>run()</script></body></html>`,
			want:         []string{"You need to enable JavaScript to run this app."},
			mustNotShare: []string{"run()", "Guide"},
		},
		{
			name: "no markup",
			page: "just text & more",
			want: []string{"just text & more"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := articleText(tt.page)
			rest := got
			for _, want := range tt.want {
				i := strings.Index(rest, want)
				if i < 0 {
					t.Fatalf("text lacks %q (or has it too early):\n%s", want, got)
				}
				rest = rest[i+len(want):]
			}
			for _, not := range tt.mustNotShare {
				if strings.Contains(got, not) {
					t.Errorf("text contains %q:\n%s", not, got)
				}
			}
			if strings.Contains(got, "\n\n\n") || got != strings.TrimSpace(got) {
				t.Errorf("text has loose white space: %q", got)
			}
		})
	}
}
