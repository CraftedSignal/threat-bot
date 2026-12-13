package pipeline

import "testing"

// "hang" matched inside "Exchange" and "change", so a brief about Microsoft
// Exchange with no escalation phrase counted as a pure denial of service and
// lost its high or critical label.
func TestPureDoSSignalsMatchWholeWords(t *testing.T) {
	for name, c := range map[string]struct {
		title, summary string
		want           bool
	}{
		"product name containing a signal":  {"Microsoft Exchange Server: Outlook Web Access cross-site scripting (CVE-2099-7001)", "A crafted email runs JavaScript in the reader's webmail session.", false},
		"ordinary word containing a signal": {"Acme Gateway: Server-side request forgery (CVE-2099-7002)", "A configuration change endpoint lets remote attackers reach internal services. The setting is unchanged by upgrades.", false},
		"place name containing a signal":    {"Acme Router: Hard-coded credentials (CVE-2099-7003)", "Devices sold in Shanghai ship with a fixed password.", false},
		"service hangs":                     {"Acme Gateway: Malformed packet handling (CVE-2099-7004)", "A malformed packet makes the service hang until it is restarted.", true},
		"service is hanging":                {"Acme Gateway: Malformed packet handling (CVE-2099-7004)", "Repeated requests leave the worker hanging.", true},
		"service hanged":                    {"Acme Gateway: Malformed packet handling (CVE-2099-7004)", "The worker hanged after the request.", true},
		// The change only narrows the cap: wording the substrings never matched stays unmatched.
		"wording the cap never matched": {"Acme Gateway: Malformed packet handling (CVE-2099-7006)", "The management interface keeps freezing.", false},
		"device crashes":                {"Acme Gateway: Malformed packet handling (CVE-2099-7005)", "A malformed packet crashes the device.", true},
		"interface freezes":             {"Acme Gateway: Malformed packet handling (CVE-2099-7006)", "The management interface freezes on a long header.", true},
		"denial of service":             {"Acme Gateway: Denial of service (CVE-2099-7007)", "Remote attackers can cause a denial of service.", true},
		"crash with code execution":     {"Acme Gateway: Heap corruption (CVE-2099-7008)", "A malformed packet crashes the device and may allow remote code execution.", false},
	} {
		if got := isPureDoS(c.title, c.summary, "", nil); got != c.want {
			t.Errorf("%s: isPureDoS = %v, want %v", name, got, c.want)
		}
	}
}
