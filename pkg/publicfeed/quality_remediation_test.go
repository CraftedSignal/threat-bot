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
//  8. A release number stands near a remediation word in a sentence that does
//     not say the release fixes anything: "a fix is expected in version X",
//     "introduced by a patch in version X", "a crafted update request to
//     version X".
//  9. The sentence denies the fix in words the check does not know: "has yet
//     to publish a patch", "lack a fix", "neither a patch nor a workaround",
//     "failed to fix", "can be bypassed", "Patch: TBD", "hasn’t fixed" with a
//     typographic apostrophe.
//  10. A sentence is cut at an abbreviation or at a wrapped line, so the denial
//     lands in another piece than the release it is about.
//  11. A release written with a leading v is not read as a release.
//  12. An instruction that does not count ("update the asset inventory") hides
//     the one that follows it in the same sentence ("then disable the plugin").
//  13. A negated formula counts as an instruction: "are not advised to
//     upgrade".
//  14. "updates" or "verify ... against" accept a configuration or usage check:
//     "check whether automatic updates are enabled", "verify current usage
//     against vendor licensing guidance".
//  15. A word that can deny is part of the flaw's name, and the fix sentence is
//     held: "the authentication bypass was fixed in X", "fixes this denial of
//     service caused by a partial write".
//  16. A sentence that begins with a lower-case product name is not cut from
//     the denial before it: "No workaround exists. widgetd 1.0.12 fixes it."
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
		{name: "fixed in a release with a leading v", response: "Fixed in v2.4.1."},
		{name: "upgrading to a release with a leading v", response: "Upgrading to v1.0.12 resolves the issue."},
		{name: "fix is available in a release", response: "A fix is available in version 1.0.12."},
		{name: "release contains a fix", response: "Version 1.0.12 contains a fix for this issue."},
		{name: "release named as the resolution", response: "The CVE Program identifies version 1.6.0 or higher as the resolution for this vulnerability in Widget."},
		{name: "long product name before the release", response: "The CVE Program recommends updating the Widget Secure Server for Example, Sample and other agents plugin to version 1.5.13 or later."},
		{name: "release in parentheses", response: "The source indicates that updating the Widget plugin to the latest available version (at least 3.24.4) is recommended as a solution."},
		{name: "fixed releases listed", response: "Fixed releases are 4.3.2 for the 3.5.0 branch (affected >= 3.5.0, < 4.3.2) and 4.5.0 for the 4.4.0 branch."},
		{name: "watch a portal for firmware updates", response: "No fixed version is currently specified by the source. Users should monitor the Widget support portal for firmware updates."},
		{name: "ask support about security updates", response: "Contact Widget customer support to inquire about firmware security updates for the affected products."},
		{name: "consult the vendor's security updates", response: "Consult Widget security updates for information regarding affected packages and available remediations."},
		{name: "watch project communications", response: "There is currently no official fix available from the vendor. Organizations are advised to monitor official project communications for status updates."},
		{name: "watch the project for patches", response: "No fixed release information is currently available. Users are advised to monitor the upstream Widget project for patches addressing the flaw."},
		{name: "flaw named by a word that can deny", response: "The authentication bypass was fixed in Widget 1.0.12."},
		{name: "flaw described after the fix", response: "Version 1.0.12 fixes this denial of service caused by a partial write."},
		{name: "fix after a lower-case product name", response: "No workaround exists. widgetd 1.0.12 fixes the issue."},
		{name: "action after an inventory step", response: "Users are advised to update the asset inventory, then disable the plugin."},
		{name: "action after an inventory step in a formula", response: "Administrators are urged to update their CMDB, then restrict access to the admin page."},

		{name: "affected range is not a fix", response: "Versions 1.0.0 through 1.0.11 are affected.", reject: true},
		{name: "denial next to a range", response: "Versions before 1.0.12 are affected and the source does not name a fixed version.", reject: true},
		{name: "no fix in that release", response: "No fix is included in version 1.0.12.", reject: true},
		{name: "score next to patch", response: "The flaw is rated CVSS 9.8 and a patch is expected.", reject: true},
		{name: "unknown remediation", response: "Remediation for this vulnerability is currently unknown.", reject: true},
		{name: "no official fix", response: "No official fix is available. The vendor did not respond to the report.", reject: true},
		{name: "watching for attacks", response: "No remediation is identified. Verify the installation status of the affected version and monitor for unauthorized activity.", reject: true},
		{name: "usage check that names the vendor", response: "Verify current usage of the vendor plugin. No patch is currently available.", reject: true},
		{name: "updates without a remediation context", response: "Monitor the project for updates.", reject: true},
		{name: "fix only expected", response: "A fix is expected in version 2.0.1.", reject: true},
		{name: "flaw introduced by a patch", response: "The flaw was introduced by a patch in version 2.3.0.", reject: true},
		{name: "update as a noun in an attack description", response: "Attackers exploit this by sending a crafted update request to version 1.0.11.", reject: true},
		{name: "patch not yet published", response: "The vendor has yet to publish a patch for version 1.0.11.", reject: true},
		{name: "releases lack a fix", response: "All releases through 1.0.11 lack a fix.", reject: true},
		{name: "neither patch nor workaround", response: "Version 1.0.11 is affected and neither a patch nor a workaround exists.", reject: true},
		{name: "release failed to fix", response: "Version 1.0.12 failed to fix the issue.", reject: true},
		{name: "patch can be bypassed", response: "The patch released as 1.0.12 can be bypassed.", reject: true},
		{name: "fix unverified", response: "It is unverified that release 1.0.12 resolves the flaw.", reject: true},
		{name: "typographic apostrophe in a denial", response: "The vendor hasn’t fixed this in version 1.0.11.", reject: true},
		{name: "placeholder for the patch", response: "Patch: TBD (affected 1.0.11)", reject: true},
		{name: "fixed version none", response: "Fixed version: none (latest is 1.0.11).", reject: true},
		{name: "denial before an abbreviation", response: "No fix is available, e.g. for the update channel of version 1.0.11.", reject: true},
		{name: "denial before a company suffix", response: "There is no patch yet for Widget Inc. and its update service 1.0.11.", reject: true},
		{name: "denial on a wrapped line", response: "No fix is available for\nversion 1.0.11 of the Patch Manager.", reject: true},
		{name: "negated formula", response: "Users are not advised to upgrade to any release.", reject: true},
		{name: "nothing fixed", response: "Nothing has been fixed in version 1.0.11.", reject: true},
		{name: "fix expected in a release", response: "The flaw is expected to be fixed in version 2.0.1.", reject: true},
		{name: "fix announced for a release", response: "A fix will be available in version 2.0.1.", reject: true},
		{name: "flaw left unfixed", response: "The flaw remains unfixed in the branch patched with version 1.0.11.", reject: true},
		{name: "configuration check about updates", response: "No fix is available. Check whether automatic updates are enabled.", reject: true},
		{name: "usage check against vendor guidance", response: "Verify current usage against vendor licensing guidance. Affected versions are unknown.", reject: true},
		{name: "inventory check against a vendor list", response: "Verify your asset inventory against the vendor list to determine affected versions.", reject: true},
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
