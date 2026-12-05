package main

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func extractIOCs(text string) (ips, urls, emails, paths []string) {
	ipRe := regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b`)
	urlRe := regexp.MustCompile(`https?://[^\s"'<>]{4,}`)
	emRe := regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	pathRe := regexp.MustCompile(`(?i)(?:[A-Za-z]:\\|\\\\|/var/|/tmp/|/etc/|/home/|/usr/)[^\s"'<>]{2,}`)
	seen := map[string]bool{}
	add := func(list *[]string, v string) {
		if seen[v] {
			return
		}
		seen[v] = true
		*list = append(*list, v)
	}
	for _, m := range ipRe.FindAllString(text, 50) {
		add(&ips, m)
	}
	for _, m := range urlRe.FindAllString(text, 50) {
		add(&urls, trunc(m, 160))
	}
	for _, m := range emRe.FindAllString(text, 50) {
		add(&emails, m)
	}
	for _, m := range pathRe.FindAllString(text, 50) {
		add(&paths, trunc(m, 120))
	}
	return
}

// iocsToFindings converts extracted IOCs into c2Finding records.
func iocsToFindings(src string, ips, urls, emails, paths []string) []c2Finding {
	var fs []c2Finding
	for _, v := range ips {
		fs = append(fs, c2Finding{RuleID: "IOC-IP", Title: "IPv4 address", Severity: "info",
			Score: 1, Tactic: "Discovery", Technique: "T1016", File: src, Evidence: v,
			Detail: "Extracted IPv4 indicator.", Fprint: fingerprint("ip", v)})
	}
	for _, v := range urls {
		fs = append(fs, c2Finding{RuleID: "IOC-URL", Title: "URL", Severity: "info",
			Score: 1, Tactic: "Command and Control", Technique: "T1071", File: src, Evidence: v,
			Detail: "Extracted URL indicator.", Fprint: fingerprint("url", v)})
	}
	for _, v := range emails {
		fs = append(fs, c2Finding{RuleID: "IOC-EMAIL", Title: "Email address", Severity: "info",
			Score: 1, Tactic: "Initial Access", Technique: "T1566", File: src, Evidence: v,
			Detail: "Extracted email indicator.", Fprint: fingerprint("em", v)})
	}
	for _, v := range paths {
		fs = append(fs, c2Finding{RuleID: "IOC-PATH", Title: "Filesystem path", Severity: "info",
			Score: 1, Tactic: "Discovery", Technique: "T1083", File: src, Evidence: v,
			Detail: "Extracted path indicator.", Fprint: fingerprint("path", v)})
	}
	return fs
}

// mergeFindings concatenates and de-duplicates findings by fingerprint.
func mergeFindings(sets ...[]c2Finding) []c2Finding {
	seen := map[string]bool{}
	var out []c2Finding
	for _, set := range sets {
		for _, f := range set {
			key := f.Fprint
			if key == "" {
				key = fingerprint(f.RuleID, f.Title, f.Evidence, strconv.Itoa(f.Line))
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, f)
		}
	}
	sortFindings(out)
	return out
}

// timelineEvent is a simple ordered event for planner/report timelines.
type timelineEvent struct {
	TS     string
	Phase  string
	Title  string
	Detail string
}

func groupFindingsByTechnique(fs []c2Finding) map[string][]c2Finding {
	m := map[string][]c2Finding{}
	for _, f := range fs {
		k := f.Technique
		if k == "" {
			k = "(none)"
		}
		m[k] = append(m[k], f)
	}
	return m
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// attackCoverageText returns the coverage matrix as plain text (CLI).
func attackCoverageText() string {
	byTactic := map[string]int{}
	byTech := map[string]bool{}
	for _, e := range catalog {
		tac := e.Tactic
		if tac == "" {
			tac = "(unmapped)"
		}
		byTactic[tac]++
		byTech[e.Technique] = true
	}
	var b strings.Builder
	b.WriteString(appName + " ATT&CK coverage: " + strconv.Itoa(len(byTech)) + " techniques\n")
	var tacs []string
	for k := range byTactic {
		tacs = append(tacs, k)
	}
	sort.Strings(tacs)
	for _, tac := range tacs {
		b.WriteString(fmt.Sprintf("  %-40s %d\n", tac, byTactic[tac]))
	}
	return b.String()
}
