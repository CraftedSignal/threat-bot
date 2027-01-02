package pipeline

import "testing"

// Earlier releases linked rules of these two projects to a branch that does not
// exist. Failure cases: a changed rule no longer finds the brief published under
// the old link and gets a second one; two rules, or the same path in another
// project, count as one link.
func TestCorrectedRuleLinksKeepTheirIdentity(t *testing.T) {
	const sigma, splunk = "https://github.com/SigmaHQ/sigma/blob/", "https://github.com/splunk/security_content/blob/"
	for old, now := range map[string]string{
		sigma + "main/rules/windows/a.yml":        sigma + "master/rules/windows/a.yml",
		splunk + "main/detections/endpoint/b.yml": splunk + "develop/detections/endpoint/b.yml",
	} {
		if SourceURLHash(old) != SourceURLHash(now) {
			t.Errorf("%s and %s are different links", old, now)
		}
	}
	for a, b := range map[string]string{
		sigma + "main/rules/windows/a.yml":                       sigma + "master/rules/windows/c.yml",
		"https://github.com/example/rules/blob/main/rules/a.yml": "https://github.com/example/rules/blob/master/rules/a.yml",
	} {
		if SourceURLHash(a) == SourceURLHash(b) {
			t.Errorf("%s and %s are the same link", a, b)
		}
	}
}
