package main

import (
	"path/filepath"
	"strconv"
	"strings"
)

func convert(fs []c2Finding) []Finding {
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		var attck []string
		if f.Technique != "" {
			attck = append(attck, f.Technique)
		}
		subj := f.Tactic
		if f.File != "" {
			if subj != "" {
				subj += " · "
			}
			subj += filepath.Base(f.File)
			if f.Line > 0 {
				subj += ":" + strconv.Itoa(f.Line)
			}
		}
		out = append(out, Finding{
			ID: f.RuleID, Severity: strings.ToUpper(f.Severity), Title: f.Title,
			Subject: subj, Description: f.Detail, Evidence: f.Evidence,
			ATTCK: attck, Remediation: f.Detection, Reference: firstNonEmpty(f.Refs...),
		})
	}
	return out
}

func report(op, target string, fs []c2Finding, extra func(*Report)) *Report {
	sortFindings(fs)
	r := newReport(op, target)
	if extra != nil {
		extra(r)
	}
	for _, f := range convert(fs) {
		r.AddFinding(f)
	}
	if len(fs) == 0 {
		r.Note("No C2 indicators matched — clean, or the artifact is outside this tool's signature set.")
	}
	r.Note("Offline detection only — OC2 performs no network, beacon or control activity.")
	return r
}
