package feeds

import (
	"regexp"
	"strings"
)

var (
	ja3BrowserRe = regexp.MustCompile(`(?i)msie|trident/|internet explorer|mozilla/|opera|safari|chrom|firefox|\bedge\b`)
	// "Malware Test FP" rows are traffic captured on infected machines; the
	// client is often the victim's own browser, so they prove nothing.
	ja3TestFPRe  = regexp.MustCompile(`(?i)test fp`)
	ja3MalwareRe = regexp.MustCompile(`(?i)malware:|dridex|qakbot|qbot|emotet|trickbot|icedid|ursnif|gozi|gootkit|\btbot\b|skynet|zeus|tofsee|cobalt ?strike|sliver|meterpreter|\brat\b|stealer|botnet|adware`)
	ja3ScannerRe = regexp.MustCompile(`(?i)metasploit|scanner|nmap|sslyze|sslscan|testssl|masscan|zgrab|burp`)
	// Shared system TLS stacks and guesses: browsers on the same OS produce
	// these JA3s too, so they must never count against a client.
	ja3AmbiguousRe = regexp.MustCompile(`(?i)used by many|many (programs|apps|desktop)|default|unknown|maybe|possibly|multiple platforms|electron|node-webkit|generic|system|framework|cfnetwork|nsurlsession|networking`)
)

// Order matters: browser > test sample > malware > scanner > ambiguous > tool.
func classifyJA3(desc string) (kind, family string) {
	fam := familyOf(desc)
	switch {
	case fam != "" || ja3BrowserRe.MatchString(desc):
		return "browser", fam
	case ja3TestFPRe.MatchString(desc) && !strings.Contains(strings.ToLower(desc), "malware:"):
		return "unknown", ""
	case ja3MalwareRe.MatchString(desc):
		return "malware", ""
	case ja3ScannerRe.MatchString(desc):
		return "tool", ""
	case ja3AmbiguousRe.MatchString(desc):
		return "unknown", ""
	}
	return "tool", ""
}
