package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OC2 [ACTION] [ARG] [OPTIONS]            (no arguments = interactive menu)")
	u.P("DEFENSIVE / blue-team: offline detection of C2 indicators; no network activity.")
	u.H("Actions")
	u.F("--scan PATH", "Scan a file or directory (default)")
	u.F("--decode DATA", "Entropy + multi-layer decode of a blob")
	u.F("--profile FILE", "Audit a malleable C2 profile / config")
	u.F("--catalog [Q]", "List or search the C2 technique catalog")
	u.F("--sigma", "Emit a Sigma ruleset to stdout")
	u.F("--demo FILE", "Write a synthetic C2 sample")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.P("")
	u.P("Exit status for --scan/--profile: 0 = clean, 3 = HIGH/CRITICAL findings.")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		scan, decode, profile, demo, saveFile string
		catalogQ                              string
		doCatalog, doSigma                    bool
		jsonOut, noCol, ver, help             bool
	)
	fs.StringVar(&scan, "scan", "", "")
	fs.StringVar(&decode, "decode", "", "")
	fs.StringVar(&profile, "profile", "", "")
	fs.BoolVar(&doCatalog, "catalog", false, "")
	fs.StringVar(&catalogQ, "query", "", "")
	fs.BoolVar(&doSigma, "sigma", false, "")
	fs.StringVar(&demo, "demo", "", "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&ver, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if ver {
		fmt.Println(appName, appVersion)
		return 0
	}
	strong := func(r *Report) int {
		code := cliFinish(r, nil, jsonOut, saveFile)
		if code == 0 {
			for _, f := range r.Findings {
				if sevRank(f.Severity) >= 4 {
					return 3
				}
			}
		}
		return code
	}
	switch {
	case doSigma:
		fmt.Print(generateSigma())
		return 0
	case doCatalog:
		q := catalogQ
		if q == "" && len(pos) > 0 {
			q = pos[0]
		}
		if r, ok := catalogDetail(strings.ToUpper(q)); ok {
			return cliFinish(r, nil, jsonOut, saveFile)
		}
		r := catalogReport(q)
		if jsonOut {
			return cliFinish(r, nil, jsonOut, saveFile)
		}
		r.Print()
		return 0
	case decode != "":
		return cliFinish(decodeReport(decode, "cli-blob"), nil, jsonOut, saveFile)
	case profile != "":
		pf, err := parseC2Profile(cleanPath(profile))
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		return strong(report("C2 Profile Audit", profile, pf, nil))
	case demo != "":
		if err := os.WriteFile(cleanPath(demo), []byte(demoSample()), 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r := newReport("Generate Demo", demo)
		r.AddHL("Written", demo)
		return cliFinish(r, nil, jsonOut, saveFile)
	default:
		target := scan
		if target == "" && len(pos) > 0 {
			target = pos[0]
		}
		if target == "" {
			return cliFail("no input (try --scan PATH, --decode DATA, --profile FILE or --catalog)")
		}
		r, _, err := scanTarget(cleanPath(target))
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		return strong(r)
	}
}

type CatalogEntry struct {
	ID        string
	Name      string
	Category  string
	Platform  string
	Tactic    string
	Technique string
	Severity  string
	Summary   string
	Detail    string
	Commands  []string
	Markers   []string
	Detection []string
	Refs      []string
	Tags      []string
}

type c2Finding struct {
	RuleID    string   `json:"ruleId"`
	Title     string   `json:"title"`
	Severity  string   `json:"severity"`
	Score     int      `json:"score"`
	Tactic    string   `json:"tactic"`
	Technique string   `json:"technique"`
	File      string   `json:"file,omitempty"`
	Line      int      `json:"line,omitempty"`
	Evidence  string   `json:"evidence,omitempty"`
	Detail    string   `json:"detail,omitempty"`
	Detection string   `json:"detection,omitempty"`
	Refs      []string `json:"refs,omitempty"`
	Fprint    string   `json:"fingerprint"`
}

var c2SevRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

var c2SevWeight = map[string]int{"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 1}

func fingerprint(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h[:])[:16]
}

var catalog = []CatalogEntry{
	{
		ID: "C2-HTTP-BEACON", Name: "HTTP GET/POST beacon profile", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "high",
		Summary:   "Periodic HTTP beacon with jitter; malleable URI/headers.",
		Detail:    "Periodic HTTP beacon with jitter; malleable URI/headers. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# HTTP GET/POST beacon profile", "# MITRE T1071.001"},
		Markers:   []string{"HttpGet", "HttpPost", "beacon_interval", "jitter"},
		Detection: []string{"Hunt markers of HTTP GET/POST beacon profile", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-HTTPS-BEACON", Name: "HTTPS beacon with custom JA3", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1573.002", Severity: "high",
		Summary:   "TLS beacon; custom cipher suites / JA3 fingerprints.",
		Detail:    "TLS beacon; custom cipher suites / JA3 fingerprints. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# HTTPS beacon with custom JA3", "# MITRE T1573.002"},
		Markers:   []string{"HttpsBeacon", "ja3", "tls.?cipher"},
		Detection: []string{"Hunt markers of HTTPS beacon with custom JA3", "Map to T1573.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1573.002"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-DNS-BEACON", Name: "DNS TXT/A beacon tunnel", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.004", Severity: "high",
		Summary:   "DNS beacon using TXT/A/AAAA long labels for C2.",
		Detail:    "DNS beacon using TXT/A/AAAA long labels for C2. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# DNS TXT/A beacon tunnel", "# MITRE T1071.004"},
		Markers:   []string{"DnsBeacon", "dns.?tunnel", "TXT.*beacon"},
		Detection: []string{"Hunt markers of DNS TXT/A beacon tunnel", "Map to T1071.004", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.004"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-DOH", Name: "DNS-over-HTTPS C2", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.004", Severity: "medium",
		Summary:   "C2 over DoH providers to blend with legit DNS.",
		Detail:    "C2 over DoH providers to blend with legit DNS. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# DNS-over-HTTPS C2", "# MITRE T1071.004"},
		Markers:   []string{"dns-over-https", "dns\\.google", "cloudflare-dns"},
		Detection: []string{"Hunt markers of DNS-over-HTTPS C2", "Map to T1071.004", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.004"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-SMB-BEACON", Name: "SMB named-pipe beacon", Category: "C2Profile", Platform: "windows",
		Tactic: "TA0011", Technique: "T1071", Severity: "high",
		Summary:   "Beacon over SMB named pipes for lateral C2.",
		Detail:    "Beacon over SMB named pipes for lateral C2. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# SMB named-pipe beacon", "# MITRE T1071"},
		Markers:   []string{"SmbBeacon", "named.?pipe.*beacon", "\\\\\\\\\\.\\\\pipe\\\\"},
		Detection: []string{"Hunt markers of SMB named-pipe beacon", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-TCP-STAGER", Name: "Raw TCP stager connect", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1095", Severity: "medium",
		Summary:   "Non-HTTP TCP stager for initial payload fetch.",
		Detail:    "Non-HTTP TCP stager for initial payload fetch. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Raw TCP stager connect", "# MITRE T1095"},
		Markers:   []string{"TcpStager", "raw.?tcp.?stager"},
		Detection: []string{"Hunt markers of Raw TCP stager connect", "Map to T1095", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1095"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-ICMP", Name: "ICMP C2 channel", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1095", Severity: "medium",
		Summary:   "C2 data in ICMP echo payload.",
		Detail:    "C2 data in ICMP echo payload. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# ICMP C2 channel", "# MITRE T1095"},
		Markers:   []string{"icmp.?c2", "ICMP.?tunnel", "echo.?payload"},
		Detection: []string{"Hunt markers of ICMP C2 channel", "Map to T1095", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1095"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-MALLEABLE-UA", Name: "Malleable User-Agent transform", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "low",
		Summary:   "Custom User-Agent strings matching enterprise browsers.",
		Detail:    "Custom User-Agent strings matching enterprise browsers. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Malleable User-Agent transform", "# MITRE T1071.001"},
		Markers:   []string{"set\\s+useragent", "User-Agent:"},
		Detection: []string{"Hunt markers of Malleable User-Agent transform", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-MALLEABLE-URI", Name: "Malleable URI transform", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "medium",
		Summary:   "URI patterns mimicking CDN/API paths.",
		Detail:    "URI patterns mimicking CDN/API paths. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Malleable URI transform", "# MITRE T1071.001"},
		Markers:   []string{"set\\s+uri", "http-get\\s*\\{", "http-post\\s*\\{"},
		Detection: []string{"Hunt markers of Malleable URI transform", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-MALLEABLE-HDR", Name: "Malleable header transform", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "medium",
		Summary:   "Custom HTTP headers (Cookie, X-Request-ID) carrying data.",
		Detail:    "Custom HTTP headers (Cookie, X-Request-ID) carrying data. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Malleable header transform", "# MITRE T1071.001"},
		Markers:   []string{"header\\s+\\\"Cookie\\\"", "header\\s+\\\"X-", "metadata\\s*\\{"},
		Detection: []string{"Hunt markers of Malleable header transform", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-JITTER", Name: "Beacon jitter configuration", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "low",
		Summary:   "Jitter percentage to randomize beacon interval.",
		Detail:    "Jitter percentage to randomize beacon interval. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Beacon jitter configuration", "# MITRE T1071"},
		Markers:   []string{"set\\s+jitter", "jitter\\s*=\\s*\\d+"},
		Detection: []string{"Hunt markers of Beacon jitter configuration", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-SLEEPTIME", Name: "Beacon sleep time", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "low",
		Summary:   "Long sleep to evade sandbox / reduce noise.",
		Detail:    "Long sleep to evade sandbox / reduce noise. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Beacon sleep time", "# MITRE T1071"},
		Markers:   []string{"set\\s+sleeptime", "sleep_time\\s*="},
		Detection: []string{"Hunt markers of Beacon sleep time", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-SPAWNTO", Name: "Beacon spawnto process", Category: "C2Profile", Platform: "windows",
		Tactic: "TA0011", Technique: "T1055", Severity: "medium",
		Summary:   "Configure process used for injection (rundll32/werfault).",
		Detail:    "Configure process used for injection (rundll32/werfault). For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Beacon spawnto process", "# MITRE T1055"},
		Markers:   []string{"set\\s+spawnto", "spawnto_x64"},
		Detection: []string{"Hunt markers of Beacon spawnto process", "Map to T1055", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1055"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-INJECT", Name: "Beacon inject API family", Category: "C2Profile", Platform: "windows",
		Tactic: "TA0011", Technique: "T1055", Severity: "high",
		Summary:   "CreateRemoteThread / NtMapViewOfSection inject settings.",
		Detail:    "CreateRemoteThread / NtMapViewOfSection inject settings. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Beacon inject API family", "# MITRE T1055"},
		Markers:   []string{"inject\\s+\\{", "CreateRemoteThread", "NtMapViewOfSection"},
		Detection: []string{"Hunt markers of Beacon inject API family", "Map to T1055", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1055"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-PROXY", Name: "Beacon proxy awareness", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1090", Severity: "medium",
		Summary:   "Use system / explicit HTTP proxy for egress.",
		Detail:    "Use system / explicit HTTP proxy for egress. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Beacon proxy awareness", "# MITRE T1090"},
		Markers:   []string{"set\\s+proxy", "proxy_type", "HTTPS_PROXY"},
		Detection: []string{"Hunt markers of Beacon proxy awareness", "Map to T1090", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1090"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-FRONTING", Name: "Domain fronting / CDN", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1090.004", Severity: "high",
		Summary:   "CDN domain fronting (Host header != SNI).",
		Detail:    "CDN domain fronting (Host header != SNI). For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Domain fronting / CDN", "# MITRE T1090.004"},
		Markers:   []string{"domain.?front", "Host:\\s+\\S+\\s+.*SNI", "cdn.?front"},
		Detection: []string{"Hunt markers of Domain fronting / CDN", "Map to T1090.004", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1090.004"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-REDIRECTOR", Name: "HTTP redirector / relay", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1090", Severity: "medium",
		Summary:   "Apache/Nginx rewrite redirector in front of teamserver.",
		Detail:    "Apache/Nginx rewrite redirector in front of teamserver. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# HTTP redirector / relay", "# MITRE T1090"},
		Markers:   []string{"ProxyPass", "RewriteRule.*teamserver", "redirector"},
		Detection: []string{"Hunt markers of HTTP redirector / relay", "Map to T1090", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1090"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-STAGELESS", Name: "Stageless payload profile", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1105", Severity: "medium",
		Summary:   "Stageless beacon (full payload in initial) vs staged.",
		Detail:    "Stageless beacon (full payload in initial) vs staged. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Stageless payload profile", "# MITRE T1105"},
		Markers:   []string{"stageless", "stage\\s*=\\s*false"},
		Detection: []string{"Hunt markers of Stageless payload profile", "Map to T1105", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1105"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-STAGED", Name: "Staged payload profile", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1105", Severity: "medium",
		Summary:   "Stager fetches second stage from C2.",
		Detail:    "Stager fetches second stage from C2. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Staged payload profile", "# MITRE T1105"},
		Markers:   []string{"stage\\s*\\{", "stager"},
		Detection: []string{"Hunt markers of Staged payload profile", "Map to T1105", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1105"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-KILLDATE", Name: "Kill date configuration", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1489", Severity: "low",
		Summary:   "Beacon self-disables after a date.",
		Detail:    "Beacon self-disables after a date. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Kill date configuration", "# MITRE T1489"},
		Markers:   []string{"set\\s+killdate", "kill_date"},
		Detection: []string{"Hunt markers of Kill date configuration", "Map to T1489", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1489"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-MAXRETRY", Name: "Max retry / exit hygiene", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1070", Severity: "low",
		Summary:   "Exit after N failed check-ins.",
		Detail:    "Exit after N failed check-ins. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Max retry / exit hygiene", "# MITRE T1070"},
		Markers:   []string{"set\\s+maxretry", "max_retry"},
		Detection: []string{"Hunt markers of Max retry / exit hygiene", "Map to T1070", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1070"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-DNS-STAGER", Name: "DNS stager (A/TXT)", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.004", Severity: "medium",
		Summary:   "Stager fetches stage via DNS.",
		Detail:    "Stager fetches stage via DNS. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# DNS stager (A/TXT)", "# MITRE T1071.004"},
		Markers:   []string{"dns.?stager", "nslookup.*stage"},
		Detection: []string{"Hunt markers of DNS stager (A/TXT)", "Map to T1071.004", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.004"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-WEBDAV", Name: "WebDAV C2 / staging", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "medium",
		Summary:   "WebDAV PROPFIND/PUT used for C2 or staging.",
		Detail:    "WebDAV PROPFIND/PUT used for C2 or staging. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# WebDAV C2 / staging", "# MITRE T1071.001"},
		Markers:   []string{"WebDAV", "PROPFIND", "PROPPATCH"},
		Detection: []string{"Hunt markers of WebDAV C2 / staging", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-GRAPH", Name: "Microsoft Graph / OAuth C2", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1102", Severity: "high",
		Summary:   "C2 via Graph API / Outlook / Teams as dead drop.",
		Detail:    "C2 via Graph API / Outlook / Teams as dead drop. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Microsoft Graph / OAuth C2", "# MITRE T1102"},
		Markers:   []string{"graph\\.microsoft\\.com", "api\\.dropboxapi\\.com", "oauth.?c2"},
		Detection: []string{"Hunt markers of Microsoft Graph / OAuth C2", "Map to T1102", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1102"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-SLACK", Name: "Slack / Discord webhook C2", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1102.002", Severity: "medium",
		Summary:   "C2 over Slack/Discord webhooks or bots.",
		Detail:    "C2 over Slack/Discord webhooks or bots. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Slack / Discord webhook C2", "# MITRE T1102.002"},
		Markers:   []string{"hooks\\.slack\\.com", "discord\\.com/api/webhooks", "slack.?c2"},
		Detection: []string{"Hunt markers of Slack / Discord webhook C2", "Map to T1102.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1102.002"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-GIST", Name: "GitHub Gist / raw dead drop", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1102.001", Severity: "medium",
		Summary:   "Fetch tasking from GitHub Gist/raw.",
		Detail:    "Fetch tasking from GitHub Gist/raw. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# GitHub Gist / raw dead drop", "# MITRE T1102.001"},
		Markers:   []string{"gist\\.github\\.com", "raw\\.githubusercontent\\.com"},
		Detection: []string{"Hunt markers of GitHub Gist / raw dead drop", "Map to T1102.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1102.001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-CS-PROFILE", Name: "Cobalt Strike malleable profile markers", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "high",
		Summary:   "CS malleable C2 profile keywords.",
		Detail:    "CS malleable C2 profile keywords. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Cobalt Strike malleable profile markers", "# MITRE T1071.001"},
		Markers:   []string{"http-get", "http-post", "http-stager", "stage\\s*\\{", "transform-meta"},
		Detection: []string{"Hunt markers of Cobalt Strike malleable profile markers", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-SLIVER", Name: "Sliver C2 profile markers", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "medium",
		Summary:   "Sliver implant mtls/http/dns listener config.",
		Detail:    "Sliver implant mtls/http/dns listener config. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Sliver C2 profile markers", "# MITRE T1071"},
		Markers:   []string{"sliver", "mtls://", "wg://"},
		Detection: []string{"Hunt markers of Sliver C2 profile markers", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-HAVOC", Name: "Havoc C2 profile markers", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "medium",
		Summary:   "Havoc demon listener / profile markers.",
		Detail:    "Havoc demon listener / profile markers. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Havoc C2 profile markers", "# MITRE T1071"},
		Markers:   []string{"havoc", "demon\\.", "DemonConfig"},
		Detection: []string{"Hunt markers of Havoc C2 profile markers", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-MYTHIC", Name: "Mythic C2 profile markers", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "medium",
		Summary:   "Mythic payload/c2 profile JSON markers.",
		Detail:    "Mythic payload/c2 profile JSON markers. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Mythic C2 profile markers", "# MITRE T1071"},
		Markers:   []string{"mythic", "callback_interval", "encrypted_exchange_check"},
		Detection: []string{"Hunt markers of Mythic C2 profile markers", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-METERPRETER", Name: "Meterpreter transport markers", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "high",
		Summary:   "Metasploit meterpreter reverse_http(s)/tcp markers.",
		Detail:    "Metasploit meterpreter reverse_http(s)/tcp markers. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Meterpreter transport markers", "# MITRE T1071"},
		Markers:   []string{"meterpreter", "reverse_https", "reverse_tcp", "ENABLE_EXITFUNC"},
		Detection: []string{"Hunt markers of Meterpreter transport markers", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-EMPIRE", Name: "PowerShell Empire listeners", Category: "C2Profile", Platform: "windows",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "medium",
		Summary:   "Empire HTTP/S listener and stager markers.",
		Detail:    "Empire HTTP/S listener and stager markers. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# PowerShell Empire listeners", "# MITRE T1071.001"},
		Markers:   []string{"Empire", "DefaultProfile", "/admin/get\\.php"},
		Detection: []string{"Hunt markers of PowerShell Empire listeners", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-POSH", Name: "PoshC2 profile markers", Category: "C2Profile", Platform: "windows",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "medium",
		Summary:   "PoshC2 implant config and URI patterns.",
		Detail:    "PoshC2 implant config and URI patterns. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# PoshC2 profile markers", "# MITRE T1071.001"},
		Markers:   []string{"PoshC2", "ImplantId", "BeaconURI"},
		Detection: []string{"Hunt markers of PoshC2 profile markers", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-KOADIC", Name: "Koadic stager markers", Category: "C2Profile", Platform: "windows",
		Tactic: "TA0011", Technique: "T1071", Severity: "low",
		Summary:   "Koadic JSRat-style stager markers.",
		Detail:    "Koadic JSRat-style stager markers. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Koadic stager markers", "# MITRE T1071"},
		Markers:   []string{"Koadic", "mshta.*http"},
		Detection: []string{"Hunt markers of Koadic stager markers", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-CUSTOM-PROTO", Name: "Custom binary protocol C2", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1095", Severity: "medium",
		Summary:   "Non-standard binary framing over TCP/UDP.",
		Detail:    "Non-standard binary framing over TCP/UDP. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Custom binary protocol C2", "# MITRE T1095"},
		Markers:   []string{"custom.?protocol", "magic.?bytes", "frame.?length"},
		Detection: []string{"Hunt markers of Custom binary protocol C2", "Map to T1095", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1095"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-QUIC", Name: "QUIC / HTTP3 C2", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "low",
		Summary:   "C2 over QUIC to evade legacy DPI.",
		Detail:    "C2 over QUIC to evade legacy DPI. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# QUIC / HTTP3 C2", "# MITRE T1071"},
		Markers:   []string{"quic", "http3", "h3-"},
		Detection: []string{"Hunt markers of QUIC / HTTP3 C2", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-WS", Name: "WebSocket C2", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "medium",
		Summary:   "Persistent WebSocket channel for C2.",
		Detail:    "Persistent WebSocket channel for C2. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# WebSocket C2", "# MITRE T1071.001"},
		Markers:   []string{"WebSocket", "Sec-WebSocket", "ws://", "wss://"},
		Detection: []string{"Hunt markers of WebSocket C2", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-PIPE-CHAIN", Name: "Named-pipe chaining", Category: "C2Profile", Platform: "windows",
		Tactic: "TA0011", Technique: "T1090", Severity: "medium",
		Summary:   "Peer-to-peer beacon chaining over SMB pipes.",
		Detail:    "Peer-to-peer beacon chaining over SMB pipes. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Named-pipe chaining", "# MITRE T1090"},
		Markers:   []string{"pipe.?chain", "smb.?chain", "link.?beacon"},
		Detection: []string{"Hunt markers of Named-pipe chaining", "Map to T1090", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1090"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-OBFUS-TRAFFIC", Name: "Traffic obfuscation / padding", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1001", Severity: "medium",
		Summary:   "Padding, prepend/append transforms to look like legit traffic.",
		Detail:    "Padding, prepend/append transforms to look like legit traffic. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Traffic obfuscation / padding", "# MITRE T1001"},
		Markers:   []string{"prepend\\s+\\\"", "append\\s+\\\"", "netbios", "base64\\s*;"},
		Detection: []string{"Hunt markers of Traffic obfuscation / padding", "Map to T1001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-HOST-PROFILE", Name: "Host header / SNI profile", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "medium",
		Summary:   "Host header and SNI values used to route/blend.",
		Detail:    "Host header and SNI values used to route/blend. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Host header / SNI profile", "# MITRE T1071.001"},
		Markers:   []string{"set\\s+host", "sni\\s*=", "servername\\s*="},
		Detection: []string{"Hunt markers of Host header / SNI profile", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-CERT-PIN", Name: "Certificate pinning in implant", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1573", Severity: "low",
		Summary:   "Implant pins teamserver cert to defeat MitM inspection.",
		Detail:    "Implant pins teamserver cert to defeat MitM inspection. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Certificate pinning in implant", "# MITRE T1573"},
		Markers:   []string{"cert.?pin", "spki.?pin", "pinned.?cert"},
		Detection: []string{"Hunt markers of Certificate pinning in implant", "Map to T1573", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1573"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-RETRY", Name: "Retry / failover hosts", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1008", Severity: "low",
		Summary:   "Multiple callback hosts with failover order.",
		Detail:    "Multiple callback hosts with failover order. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Retry / failover hosts", "# MITRE T1008"},
		Markers:   []string{"failover", "callback_hosts", "retry.?host"},
		Detection: []string{"Hunt markers of Retry / failover hosts", "Map to T1008", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1008"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-TASK-QUEUE", Name: "Task queue / job API", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "low",
		Summary:   "Async tasking queue markers in profile/logs.",
		Detail:    "Async tasking queue markers in profile/logs. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Task queue / job API", "# MITRE T1071"},
		Markers:   []string{"task.?queue", "job.?id", "pending.?tasks"},
		Detection: []string{"Hunt markers of Task queue / job API", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-OPSEC", Name: "OPSEC guards (user-agent, timezone)", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1497", Severity: "low",
		Summary:   "Implant checks locale/timezone/user before beaconing.",
		Detail:    "Implant checks locale/timezone/user before beaconing. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# OPSEC guards (user-agent, timezone)", "# MITRE T1497"},
		Markers:   []string{"opsec", "timezone.?check", "user.?guard"},
		Detection: []string{"Hunt markers of OPSEC guards (user-agent, timezone)", "Map to T1497", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1497"},
		Tags:      []string{"c2", "beacon"},
	},
	{
		ID: "C2-DETECT-JA3", Name: "Detectable JA3/JA4 clusters", Category: "C2Profile", Platform: "cross",
		Tactic: "TA0011", Technique: "T1573.002", Severity: "medium",
		Summary:   "Known-bad JA3/JA4 clusters for CS/Sliver/Metasploit.",
		Detail:    "Known-bad JA3/JA4 clusters for CS/Sliver/Metasploit. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Detectable JA3/JA4 clusters", "# MITRE T1573.002"},
		Markers:   []string{"ja3.?hash", "ja4", "tls.?fingerprint"},
		Detection: []string{"Hunt markers of Detectable JA3/JA4 clusters", "Map to T1573.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1573.002"},
		Tags:      []string{"c2", "beacon"},
	},
}

func catalogByID(id string) (CatalogEntry, bool) {
	for _, e := range catalog {
		if strings.EqualFold(e.ID, id) {
			return e, true
		}
	}
	return CatalogEntry{}, false
}

// categories returns the sorted distinct category set in the catalog.
func categories() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Category != "" && !seen[e.Category] {
			seen[e.Category] = true
			out = append(out, e.Category)
		}
	}
	sort.Strings(out)
	return out
}

// platforms returns the sorted distinct platform set in the catalog.
func platforms() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Platform != "" && !seen[e.Platform] {
			seen[e.Platform] = true
			out = append(out, e.Platform)
		}
	}
	sort.Strings(out)
	return out
}

// tactics returns the sorted distinct MITRE tactic set.
func tactics() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Tactic != "" && !seen[e.Tactic] {
			seen[e.Tactic] = true
			out = append(out, e.Tactic)
		}
	}
	sort.Strings(out)
	return out
}

// searchCatalog matches a free-text query against most text fields.
func searchCatalog(q string) []CatalogEntry {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return nil
	}
	terms := strings.Fields(q)
	var out []CatalogEntry
	for _, e := range catalog {
		hay := strings.ToLower(strings.Join([]string{e.ID, e.Name, e.Category, e.Platform, e.Tactic, e.Technique, e.Summary, e.Detail, strings.Join(e.Commands, " "), strings.Join(e.Tags, " ")}, " "))
		all := true
		for _, t := range terms {
			if !strings.Contains(hay, t) {
				all = false
				break
			}
		}
		if all {
			out = append(out, e)
		}
	}
	return out
}

// filterByCategory returns catalog entries in a category (case-insensitive).
func filterByCategory(cat string) []CatalogEntry {
	var out []CatalogEntry
	for _, e := range catalog {
		if strings.EqualFold(e.Category, cat) {
			out = append(out, e)
		}
	}
	return out
}

// filterByPlatform returns catalog entries for a platform.
func filterByPlatform(p string) []CatalogEntry {
	var out []CatalogEntry
	for _, e := range catalog {
		if strings.EqualFold(e.Platform, p) || strings.EqualFold(e.Platform, "any") || strings.EqualFold(e.Platform, "cross") {
			out = append(out, e)
		}
	}
	return out
}

type compiledMarker struct {
	entry CatalogEntry
	re    *regexp.Regexp
	raw   string
}

// buildMarkers compiles every marker in the catalog once. Markers that
// fail to compile as regex are matched as literal substrings instead.
func buildMarkers() []compiledMarker {
	var out []compiledMarker
	for _, e := range catalog {
		for _, m := range e.Markers {
			re, err := regexp.Compile("(?i)" + m)
			if err != nil {
				re = nil
			}
			out = append(out, compiledMarker{entry: e, re: re, raw: m})
		}
	}
	return out
}

// scanReader reads a stream line by line and matches catalog markers,
// producing one finding per (entry, line) hit. Deduplicated per entry/line.
func scanReader(name string, r io.Reader) []c2Finding {
	markers := buildMarkers()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	var findings []c2Finding
	seen := map[string]bool{}
	lineNo := 0
	for sc.Scan() {
		lineNo++
		text := sc.Text()
		low := strings.ToLower(text)
		for _, cm := range markers {
			hit := false
			if cm.re != nil {
				hit = cm.re.MatchString(text)
			} else {
				hit = strings.Contains(low, strings.ToLower(cm.raw))
			}
			if !hit {
				continue
			}
			key := cm.entry.ID + "#" + strconv.Itoa(lineNo)
			if seen[key] {
				continue
			}
			seen[key] = true
			ev := strings.TrimSpace(text)
			if len(ev) > 200 {
				ev = ev[:200] + "…"
			}
			findings = append(findings, c2Finding{
				RuleID:    cm.entry.ID,
				Title:     cm.entry.Name,
				Severity:  cm.entry.Severity,
				Score:     c2SevWeight[strings.ToLower(cm.entry.Severity)],
				Tactic:    cm.entry.Tactic,
				Technique: cm.entry.Technique,
				File:      name,
				Line:      lineNo,
				Evidence:  ev,
				Detail:    cm.entry.Summary,
				Detection: strings.Join(cm.entry.Detection, "; "),
				Refs:      cm.entry.Refs,
				Fprint:    fingerprint(cm.entry.ID, name, strconv.Itoa(lineNo)),
			})
		}
	}
	sortFindings(findings)
	return findings
}

// scanFile opens a file and scans it.
func scanFile(path string) ([]c2Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return scanReader(filepath.Base(path), f), nil
}

// sortFindings orders findings by severity (desc) then file/line.
func sortFindings(fs []c2Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := c2SevRank[strings.ToLower(fs[i].Severity)], c2SevRank[strings.ToLower(fs[j].Severity)]
		if ri != rj {
			return ri > rj
		}
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		return fs[i].Line < fs[j].Line
	})
}

// entropyGrade labels an entropy value.
func entropyGrade(h float64) string {
	switch {
	case h >= 7.5:
		return "very-high (packed/encrypted)"
	case h >= 6.5:
		return "high (compressed/encoded)"
	case h >= 5.0:
		return "moderate"
	case h >= 3.0:
		return "low"
	default:
		return "very-low (plain/structured)"
	}
}
