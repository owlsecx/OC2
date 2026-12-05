package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

func moduleScan(ctx context.Context) {
	printHeader("Scan Target for C2 Indicators")
	hintMsg("Point at a file or a directory; OC2 reads it offline and maps hits to ATT&CK.")
	p := askFile("File or directory to scan")
	r, n, err := scanTarget(p)
	if !handleErr(err) {
		return
	}
	okMsg(fmt.Sprintf("Scanned %d file(s), %d finding(s)", n, len(r.Findings)))
	finishReport(r)
}

func moduleDecode(ctx context.Context) {
	printHeader("Decode / Entropy Analysis")
	hintMsg("Paste an encoded blob (base64 / hex / XOR / ROT13). Finish with an empty line.")
	blob := askMultiline("Encoded data")
	if strings.TrimSpace(blob) == "" {
		warnMsg("Nothing to decode.")
		return
	}
	finishReport(decodeReport(blob, "pasted-blob"))
}

func moduleProfile(ctx context.Context) {
	printHeader("Malleable C2-Profile / Config Audit")
	p := askFile("Profile / config file")
	fs, err := parseC2Profile(p)
	if !handleErr(err) {
		return
	}
	r := report("C2 Profile Audit", p, fs, func(r *Report) { r.Add("Signatures", strconv.Itoa(countMarkers())) })
	finishReport(r)
}

func moduleCatalog(ctx context.Context) {
	printHeader("C2 Technique Catalog")
	q := ask("Search (blank = list all, or an ID like C2-xxx for detail)")
	if q != "" {
		if r, ok := catalogDetail(strings.ToUpper(q)); ok {
			finishReport(r)
			return
		}
	}
	r := catalogReport(q)
	r.Print()
	finishReport(r)
}

func moduleSigma(ctx context.Context) {
	printHeader("Generate Sigma Rules")
	data := []byte(generateSigma())
	section("ATT&CK Coverage")
	fmt.Println(attackCoverageText())
	p := saveToLocation(data, "oc2_sigma.yml")
	if p != "" {
		logResult("Generate Sigma", p, "sigma ruleset from C2 catalog")
	}
}

func moduleDemo(ctx context.Context) {
	printHeader("Generate & Scan Demo Sample")
	data := []byte(demoSample())
	p := saveToLocation(data, "oc2_demo_sample.txt")
	if p == "" {
		return
	}
	logResult("Generate Demo", p, "synthetic C2 sample")
	if askYN("Scan it now?", true) {
		r, n, err := scanTarget(p)
		if !handleErr(err) {
			return
		}
		okMsg(fmt.Sprintf("Scanned %d file(s), %d finding(s)", n, len(r.Findings)))
		finishReport(r)
	}
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Scan Target", "File/dir → C2 markers + IOCs, graded", moduleScan},
		{"2", cGreen, "Decode Blob", "Entropy + base64/hex/XOR/ROT13 recovery", moduleDecode},
		{"3", cCyan, "Profile Audit", "Audit a malleable C2 profile / config", moduleProfile},
		{"4", cCyan, "Catalog", "Browse/search 45 C2 techniques", moduleCatalog},
		{"5", cMagenta, "Sigma Rules", "Generate Sigma + ATT&CK coverage", moduleSigma},
		{"6", cMagenta, "Generate Demo", "Synthetic sample for testing", moduleDemo},
		{"S", cYellow, "Settings", "Rows, scan size", moduleSettings},
		{"H", cYellow, "History", "View & search past scans", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("WHAT IT DOES")
	h.Rows("Offline, read-only detector for command-and-control (C2) tooling.",
		"It scans files, scripts, memory dumps and malleable profiles you already",
		"have for markers of Cobalt Strike, Sliver, Mythic, Metasploit, Havoc and",
		"others, extracts IOCs, and maps every hit to MITRE ATT&CK. It never",
		"connects to, beacons to, or controls anything — it only reads data.")
	h.End()
	h.Hdr("MODULES")
	h.Rows("Scan Target    file or whole directory → graded C2 findings + IOCs",
		"Decode Blob    Shannon entropy + base64 / hex / XOR / ROT13 recovery",
		"Profile Audit  flag risky directives in a malleable C2 profile / config",
		"Catalog        knowledge base of 45 C2 techniques (search / detail)",
		"Sigma Rules    emit a Sigma ruleset + an ATT&CK coverage summary")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OC2 --help",
		"OC2 --scan ./samples --json          (exit 3 on HIGH/CRITICAL)",
		"OC2 --decode BASE64STRING            OC2 --profile beacon.profile",
		"OC2 --catalog [query]                OC2 --sigma > rules.yml",
		"OC2 --demo sample.txt")
	h.End()
}
