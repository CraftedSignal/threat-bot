package sigma

import (
	"strings"
	"testing"
)

func TestMatchEvent(t *testing.T) {
	event := map[string]any{
		"EventID":             4688,
		"Image":               `C:\Windows\System32\certutil.exe`,
		"CommandLine":         `certutil -urlcache -f http://198.51.100.7/a.exe`,
		"ParentImage":         `C:\Windows\explorer.exe`,
		"User":                `CORP\alice`,
		"DestinationIp":       "10.1.2.3",
		"DestinationPort":     "8080",
		"Initiated":           "true",
		"Signed":              false,
		"Empty":               "",
		"Nothing":             nil,
		"event.type":          []any{"start", "info"},
		"cloud":               map[string]any{"account": map[string]any{"id": "42"}},
		"TargetUserName":      "alice",
		"SubjectUserName":     "ALICE",
		"Payload":             "cmd /c whoami",
		"PathWithLiteralStar": `C:*\x`,
	}
	tests := []struct {
		name string
		rule string
		want Result
	}{
		{"exact text ignores case", "s: {Image: 'c:\\windows\\system32\\CERTUTIL.exe'}\ncondition: s", Match},
		{"exact text needs the whole value", "s: {Image: certutil.exe}\ncondition: s", NoMatch},
		{"cased text keeps case", "s: {User|cased: 'corp\\alice'}\ncondition: s", NoMatch},
		{"endswith", "s: {Image|endswith: '\\certutil.exe'}\ncondition: s", Match},
		{"startswith", "s: {Image|startswith: 'D:'}\ncondition: s", NoMatch},
		{"contains any", "s: {CommandLine|contains: [bitsadmin, urlcache]}\ncondition: s", Match},
		{"contains all", "s: {CommandLine|contains|all: [urlcache, split]}\ncondition: s", NoMatch},
		{"every field of a selection", "s: {Image|endswith: certutil.exe, User: 'CORP\\bob'}\ncondition: s", NoMatch},
		{"list of maps is an alternative", "s: [{User: 'CORP\\bob'}, {EventID: 4688}]\ncondition: s", Match},
		{"number against number", "s: {EventID: 4688}\ncondition: s", Match},
		{"number against text", "s: {DestinationPort: 8080}\ncondition: s", Match},
		{"text against number", "s: {EventID: '4688'}\ncondition: s", Match},
		{"comparison", "s: {DestinationPort|gt: 1024}\ncondition: s", Match},
		{"comparison with a text that is no number", "s: {User|gt: 1}\ncondition: s", Undecided},
		{"true as text", "s: {Initiated: true}\ncondition: s", Match},
		{"false", "s: {Signed: false}\ncondition: s", Match},
		{"wildcard", "s: {CommandLine: '*http://*/?.exe'}\ncondition: s", Match},
		{"wildcard covers the whole value", "s: {CommandLine: 'http://*'}\ncondition: s", NoMatch},
		{"backslash before a star means the star itself", "s: {Image: 'C:\\*\\certutil.exe'}\ncondition: s", NoMatch},
		{"literal star", "s: {PathWithLiteralStar: 'C:\\*\\x'}\ncondition: s", Match},
		{"regular expression searches", "s: {CommandLine|re: 'https?://[0-9.]+/'}\ncondition: s", Match},
		{"regular expression keeps case", "s: {CommandLine|re: 'URLCACHE'}\ncondition: s", NoMatch},
		{"regular expression this engine cannot run", "s: {CommandLine|re: 'cert(?=util)'}\ncondition: s", Undecided},
		{"network range", "s: {DestinationIp|cidr: [192.168.0.0/16, 10.0.0.0/8]}\ncondition: s", Match},
		{"outside the network range", "s: {DestinationIp|cidr: 192.168.0.0/16}\ncondition: s", NoMatch},
		{"network range on text", "s: {User|cidr: 10.0.0.0/8}\ncondition: s", NoMatch},
		{"other field", "s: {TargetUserName|fieldref: SubjectUserName}\ncondition: s", Match},
		{"field is there", "s: {User|exists: true}\ncondition: s", Match},
		{"field is missing", "s: {Nope|exists: true}\ncondition: s", NoMatch},
		{"null is a missing field", "s: {Nope: null}\ncondition: s", Match},
		{"null against a null value", "s: {Nothing: null}\ncondition: s", Match},
		{"null against a value", "s: {User: null}\ncondition: s", NoMatch},
		{"products disagree on null against empty text", "s: {Empty: null}\ncondition: s", Undecided},
		{"empty text", "s: {Empty: ''}\ncondition: s", Match},
		{"products disagree on empty text against a missing field", "s: {Nope: ''}\ncondition: s", Undecided},
		{"missing field does not match", "s: {Nope|contains: a}\ncondition: s", NoMatch},
		{"filter on a missing field does not exclude", "s: {EventID: 4688}\nf: {Nope|contains: a}\ncondition: s and not f", Match},
		{"filter excludes", "s: {EventID: 4688}\nf: {ParentImage|endswith: explorer.exe}\ncondition: s and not f", NoMatch},
		{"one of several values", "s: {event.type: start}\ncondition: s", Match},
		{"nested field", "s: {cloud.account.id: 42}\ncondition: s", Match},
		{"field names are exact", "s: {commandline|contains: certutil}\ncondition: s", NoMatch},
		{"keyword", "k: [mimikatz, URLCACHE]\ncondition: k", Match},
		{"keyword that is not there", "k: [mimikatz]\ncondition: k", NoMatch},
		{"all keywords", "k: {'|all': [certutil, whoami]}\ncondition: k", Match},
		{"one of", "a1: {EventID: 1}\na2: {EventID: 4688}\ncondition: 1 of a*", Match},
		{"all of", "a1: {EventID: 1}\na2: {EventID: 4688}\ncondition: all of a*", NoMatch},
		{"two of", "a1: {EventID: 4688}\na2: {User|contains: alice}\na3: {EventID: 1}\ncondition: 2 of a*", Match},
		{"two of, one matches", "a1: {EventID: 4688}\na2: {User|contains: bob}\na3: {EventID: 1}\ncondition: 2 of a*", NoMatch},
		{"decided although one part is undecided", "a: {EventID: 1}\nb: {CommandLine|re: 'x(?=y)'}\ncondition: a and b", NoMatch},
		{"undecided part decides", "a: {EventID: 4688}\nb: {CommandLine|re: 'x(?=y)'}\ncondition: a and b", Undecided},
		{"placeholder", "s: {User|expand: '%admins%'}\ncondition: s", Undecided},
		{"part of a date", "s: {EventID|hour: 3}\ncondition: s", Undecided},
		{"not equal", "s: {User|neq: 'CORP\\bob'}\ncondition: s", Match},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := detection(t, tt.rule)
			if problems, _ := CheckDetection(rule); len(problems) > 0 {
				t.Fatalf("the test rule is not valid Sigma: %v", problems)
			}
			if got := MatchEvent(rule, event); got != tt.want {
				t.Fatalf("MatchEvent = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFailedTests(t *testing.T) {
	rule := "s: {Image|endswith: '\\certutil.exe', CommandLine|contains: urlcache}\nf: {User: backup}\ncondition: s and not f"
	hit := map[string]any{"Image": `C:\Windows\certutil.exe`, "CommandLine": "certutil -urlcache -f http://x"}
	miss := map[string]any{"Image": `C:\Windows\certutil.exe`, "CommandLine": "certutil -hashfile a"}
	filtered := map[string]any{"Image": `C:\Windows\certutil.exe`, "CommandLine": "certutil -urlcache -f http://x", "User": "backup"}
	tests := []struct {
		name               string
		rule               string
		positive, negative []TestCase
		want               []string // parts the findings must contain, one entry per finding
	}{
		{"consistent rule", rule, []TestCase{{"download", []map[string]any{hit}}}, []TestCase{{"hash", []map[string]any{miss}}, {"backup", []map[string]any{filtered}}}, nil},
		{"one matching event is enough", rule, []TestCase{{"download", []map[string]any{miss, hit}}}, nil, nil},
		{"positive case misses", rule, []TestCase{{"download", []map[string]any{miss}}}, nil,
			[]string{`positive test "download" does not match the rule: CommandLine contains "urlcache" is not met (the event has "certutil -hashfile a")`}},
		{"positive case lacks the field", rule, []TestCase{{"download", []map[string]any{{"Image": `C:\certutil.exe`}}}}, nil,
			[]string{`positive test "download" does not match the rule: CommandLine contains "urlcache" is not met (the event has no field CommandLine)`}},
		{"positive case is filtered out", rule, []TestCase{{"download", []map[string]any{filtered}}}, nil,
			[]string{`positive test "download" does not match the rule: User equals "backup" is met, which the condition excludes`}},
		{"negative case matches", rule, nil, []TestCase{{"admin", []map[string]any{miss, hit}}},
			[]string{`negative test "admin" matches the rule (event 2)`}},
		{"undecided cases are no findings", "s: {CommandLine|re: 'a(?=b)'}\ncondition: s", []TestCase{{"p", []map[string]any{hit}}}, []TestCase{{"n", []map[string]any{hit}}}, nil},
		{"case without events", rule, []TestCase{{"empty", nil}}, []TestCase{{"empty", nil}}, nil},
		{"counting rule: events must at least count", "s: {EventID: 4625}\ncondition: s | count() by User > 5\ntimeframe: 5m",
			[]TestCase{{"many", []map[string]any{{"EventID": 4624}}}}, []TestCase{{"one", []map[string]any{{"EventID": 4625}}}},
			[]string{`positive test "many" does not match the rule: EventID equals "4625" is not met (the event has "4624")`}},
		{"invalid rule is reported elsewhere", "s: {EventID: 1}\ncondition: nope", []TestCase{{"p", []map[string]any{miss}}}, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FailedTests(detection(t, tt.rule), tt.positive, tt.negative)
			if len(got) != len(tt.want) {
				t.Fatalf("FailedTests = %q, want %d finding(s)", got, len(tt.want))
			}
			for i, want := range tt.want {
				if !strings.Contains(got[i], want) {
					t.Errorf("finding %d = %q, want it to contain %q", i, got[i], want)
				}
			}
		})
	}
}

// The findings go into a prompt: a long event value or value list must not
// blow it up.
func TestFailedTestsKeepsFindingsShort(t *testing.T) {
	values := make([]string, 200)
	for i := range values {
		values[i] = "'" + strings.Repeat("v", 50) + "'"
	}
	rule := detection(t, "s: {CommandLine|contains: ["+strings.Join(values[:1], ",")+", a1, a2, a3, a4, a5, a6, a7, a8]}\ncondition: s")
	got := FailedTests(rule, []TestCase{{"long", []map[string]any{{"CommandLine": strings.Repeat("x", 10_000)}}}}, nil)
	if len(got) != 1 || len(got[0]) > 1000 {
		t.Fatalf("finding has %d bytes: %.200q", len(strings.Join(got, "")), got)
	}
}
