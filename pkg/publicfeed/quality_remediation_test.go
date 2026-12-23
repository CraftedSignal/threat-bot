package publicfeed

import (
	"strings"
	"testing"
)

// The response check reads prose and decides whether a CVE brief tells its
// reader what to do. In seven days it held 187 of 284 pending drafts, and many
// of them named the fix. The ways it can fail:
//
//  1. It holds a brief that gives the fix in the advisory's own formula: "users
//     are recommended to upgrade to version X", "are advised to update".
//  2. It holds a brief that says where the fix is without an imperative: "fixed
//     in X 1.0.12", "version 1.0.12 patches the issue", "addressed by updating
//     to 1.0.12".
//  3. It holds a brief over an inflection: "advisories", "bulletins",
//     "security updates", "patches".
//  4. It holds the wording the pipeline itself prescribes for a record whose
//     ranges cannot be mapped: "verify the installed branch against current
//     vendor guidance", or a pointer such as "refer to the vendor advisory".
//  5. It holds an honest brief about a flaw without a fix that tells the
//     reader to watch the project for one: "monitor for updates".
//  6. It reads a release number that is not a fix as one: an affected range, a
//     denial that sits next to a range, or a CVSS score next to "patch".
//  7. It accepts a usage check, a statement that nothing is known, or watching
//     for attacks as a response.
func TestContentQualityRecognisesStatedRemediation(t *testing.T) {
	for _, tc := range []struct {
		name, response string
		reject         bool
	}{
		{name: "advisory formula", response: "Users are recommended to upgrade to version 1.0.12, which fixes the issue."},
		{name: "advised formula", response: "Users are advised to update to Widget 1.0.12 or later to address this vulnerability."},
		{name: "advisory formula with a list", response: "Users are recommended to upgrade to the following fixed versions:\n- Widget 2.0.30\n- Widget 1.1.63"},
		{name: "action after a colon", response: "- For versions before 1.0.12: Upgrade to 1.0.12 or later."},
		{name: "fixed in a release", response: "Fixed in Widget version 1.0.12."},
		{name: "issue is fixed in a release", response: "This issue is fixed in version 2026.02.1."},
		{name: "release patches the issue", response: "Version 1.0.12 patches the issue."},
		{name: "addressed by updating", response: "According to the CVE Program, this issue is addressed by updating to version 1.0.12 or a higher version."},
		{name: "upgrading resolves it", response: "Upgrading to version 1.0.12 is sufficient to resolve this issue."},
		{name: "vendor fixed it in a release", response: "The vendor has fixed this vulnerability in Widget 1.0.12."},
		{name: "source recommends updating", response: "The CVE Program recommends updating the Widget plugin to version 1.0.12 or later."},
		{name: "two-part release after the word version", response: "The flaw is resolved in version 4.2."},
		{name: "plural advisories", response: "No fixed version is named in the source. Monitor the official Widget security advisories for updates."},
		{name: "plural bulletins", response: "No fixed release is specified. Consult the official Widget security bulletins for a fix."},
		{name: "refer to the advisory", response: "Refer to the official Widget advisory for remediation and the fixed releases."},
		{name: "prescribed wording for unmapped ranges", response: "The supplied primary record cannot be mapped safely to release-version ranges; verify the installed branch against current vendor guidance."},
		{name: "watch the project for the fix", response: "No fix is currently available. Users are advised to monitor for updates from the Widget project."},
		{name: "watch support channels for security updates", response: "No official remediation is identified. Users should monitor official Widget support channels for security updates."},

		{name: "affected range is not a fix", response: "Versions 1.0.0 through 1.0.11 are affected.", reject: true},
		{name: "denial next to a range", response: "Versions before 1.0.12 are affected and the source does not name a fixed version.", reject: true},
		{name: "no fix in that release", response: "No fix is included in version 1.0.12.", reject: true},
		{name: "score next to patch", response: "The flaw is rated CVSS 9.8 and a patch is expected.", reject: true},
		{name: "unknown remediation", response: "Remediation for this vulnerability is currently unknown.", reject: true},
		{name: "no official fix", response: "No official fix is available. The vendor did not respond to the report.", reject: true},
		{name: "watching for attacks", response: "No remediation is identified. Verify the installation status of the affected version and monitor for unauthorized activity.", reject: true},
		{name: "usage check that names the vendor", response: "Verify current usage of the vendor plugin. No patch is currently available.", reject: true},
		{name: "updates without a remediation context", response: "Monitor the project for updates.", reject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "## Overview\nWidget permits object injection.\n\n## Recommendation\n" + tc.response
			got := strings.Join(ContentQualityIssues(ContentQualityInput{Content: body, Summary: "A security notice.", HasCVE: true}), "; ")
			if tc.reject && !strings.Contains(got, "recommendation") {
				t.Fatalf("response without remediation accepted: %q", tc.response)
			}
			if !tc.reject && got != "" {
				t.Fatalf("stated remediation rejected: %s", got)
			}
		})
	}
}
