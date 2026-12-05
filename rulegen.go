package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

func yamlEscape(s string) string {
	if s == "" {
		return "''"
	}
	if strings.ContainsAny(s, ":#{}[],&*?|<>=!%@") || strings.Contains(s, "\\") || strings.Contains(s, "\"") || strings.Contains(s, "'") {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return s
}

// generateSigma turns catalog entries into Sigma-like detection rules.
// The output is a best-effort Sigma skeleton for blue-team use; markers
// become CommandLine regex conditions. It is a generator, not a validator.
func generateSigma() string {
	var b strings.Builder
	for _, e := range catalog {
		if len(e.Markers) == 0 {
			continue
		}
		b.WriteString("title: " + yamlEscape(appName+" - "+e.Name) + "\n")
		b.WriteString("id: " + fingerprint("sigma", appName, e.ID) + "\n")
		b.WriteString("status: experimental\n")
		b.WriteString("description: " + yamlEscape(e.Summary) + "\n")
		b.WriteString("references:\n")
		for _, r := range e.Refs {
			b.WriteString("  - " + yamlEscape(r) + "\n")
		}
		b.WriteString("author: khaled.s.haddad (owlsec.org)\n")
		b.WriteString("tags:\n")
		b.WriteString("  - attack." + strings.ToLower(strings.ReplaceAll(firstToken(e.Tactic), " ", "_")) + "\n")
		if e.Technique != "" {
			b.WriteString("  - attack." + strings.ToLower(strings.ReplaceAll(e.Technique, ".", "_")) + "\n")
		}
		b.WriteString("logsource:\n")
		b.WriteString("  category: process_creation\n")
		b.WriteString("  product: " + yamlEscape(e.Platform) + "\n")
		b.WriteString("detection:\n")
		b.WriteString("  selection:\n")
		b.WriteString("    CommandLine|re:\n")
		for _, m := range e.Markers {
			b.WriteString("      - " + yamlEscape(m) + "\n")
		}
		b.WriteString("  condition: selection\n")
		b.WriteString("level: " + sigmaLevel(e.Severity) + "\n")
		b.WriteString("---\n")
	}
	return b.String()
}

// firstToken returns the first whitespace/slash-delimited token.
func firstToken(s string) string {
	s = strings.TrimSpace(s)
	for i, r := range s {
		if r == ' ' || r == '/' {
			return s[:i]
		}
	}
	if s == "" {
		return "execution"
	}
	return s
}

func sigmaLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "informational"
	}
}

func parseKeyValueLines(text string) map[string]string {
	out := map[string]string{}
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") || strings.HasPrefix(ln, ";") {
			continue
		}
		sep := "="
		if i := strings.Index(ln, ":"); i > 0 && (strings.Index(ln, "=") < 0 || i < strings.Index(ln, "=")) {
			sep = ":"
		}
		parts := strings.SplitN(ln, sep, 2)
		if len(parts) == 2 {
			out[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return out
}

// scoreConfigMap grades a set of config key=value pairs against expected hardening.
type configRule struct {
	Key      string
	BadVals  []string
	GoodVals []string
	Sev      string
	Title    string
	Tech     string
	Detail   string
}

func auditConfigMap(src string, cfg map[string]string, rules []configRule) []c2Finding {
	var fs []c2Finding
	for _, r := range rules {
		v, ok := cfg[r.Key]
		if !ok {
			continue
		}
		low := strings.ToLower(v)
		bad := false
		for _, b := range r.BadVals {
			if strings.Contains(low, strings.ToLower(b)) {
				bad = true
				break
			}
		}
		if !bad && len(r.GoodVals) > 0 {
			good := false
			for _, g := range r.GoodVals {
				if strings.EqualFold(v, g) {
					good = true
					break
				}
			}
			if !good {
				bad = true
			}
		}
		if !bad {
			continue
		}
		fs = append(fs, c2Finding{
			RuleID: "CFG-" + r.Key, Title: r.Title, Severity: r.Sev,
			Score: c2SevWeight[strings.ToLower(r.Sev)], Tactic: "Defense Evasion",
			Technique: r.Tech, File: src, Evidence: r.Key + "=" + v,
			Detail: r.Detail, Fprint: fingerprint(r.Key, v),
		})
	}
	return fs
}

// parseC2Profile extracts key=value / malleable-style directives into findings.
func parseC2Profile(path string) ([]c2Finding, error) {
	fs, err := scanFile(path)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := string(b)
	// Heuristic: count http-get/http-post blocks, jitter, sleeptime
	checks := []struct{ re, title, sev, tech string }{
		{`(?i)set\s+jitter\s+"?\d+`, "Jitter configured", "info", "T1071"},
		{`(?i)set\s+sleeptime\s+"?\d+`, "Sleep time configured", "info", "T1071"},
		{`(?i)domain.?front|cdn`, "Domain fronting indicators", "high", "T1090.004"},
		{`(?i)http-get\s*\{`, "HTTP-GET malleable block", "medium", "T1071.001"},
		{`(?i)http-post\s*\{`, "HTTP-POST malleable block", "medium", "T1071.001"},
		{`(?i)dns-beacon|DnsBeacon`, "DNS beacon configured", "high", "T1071.004"},
		{`(?i)set\s+spawnto`, "Spawnto process configured", "medium", "T1055"},
		{`(?i)set\s+killdate`, "Kill date configured", "info", "T1489"},
	}
	for _, c := range checks {
		if regexp.MustCompile(c.re).MatchString(text) {
			fs = append(fs, c2Finding{RuleID: "C2-PROF", Title: c.title, Severity: c.sev,
				Score: c2SevWeight[c.sev], Tactic: "Command and Control", Technique: c.tech,
				File: filepath.Base(path), Detail: "Profile directive detected.",
				Fprint: fingerprint(c.title, path)})
		}
	}
	return fs, nil
}

func demoSample() string {
	return "# synthetic OC2 sample (authorized lab)\nhttp-get { set uri \"/api/v2/status\"; client { header \"User-Agent\" \"Mozilla/5.0\"; metadata { netbios; prepend \"SESSIONID=\"; header \"Cookie\"; } } }\nhttp-post { set uri \"/api/v2/submit\"; }\nset sleeptime \"60000\";\nset jitter \"30\";\nset spawnto_x64 \"%windir%\\\\sysnative\\\\rundll32.exe\";\nset killdate \"2027-01-01\";\nDnsBeacon { set dns_idle \"8.8.8.8\"; }\ndomain-front example.cloudfront.net\nja3 hash = a0e9f5d64349fb13191bc781f81f42c1\n"
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
