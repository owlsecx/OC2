package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

func decodeReport(blob, src string) *Report {
	r := newReport("Blob Decode / Entropy", src)
	raw := []byte(blob)
	h := shannonEntropy(raw)
	r.AddHL("Length", strconv.Itoa(len(raw))+" bytes")
	r.AddHL("Shannon entropy", fmt.Sprintf("%.3f bits/byte — %s", h, entropyGrade(h)))
	trimmed := strings.TrimSpace(blob)
	var rows [][]string
	if d, ok := tryBase64(trimmed); ok {
		rows = append(rows, []string{"base64", trunc(oneLine(d), 70)})
	}
	if d, ok := tryBase64UTF16(trimmed); ok {
		rows = append(rows, []string{"base64→UTF-16LE", trunc(oneLine(d), 70)})
	}
	if d, ok := hexDecodeStr(trimmed); ok {
		rows = append(rows, []string{"hex", trunc(oneLine(d), 70)})
	}
	if rot := rot13(trimmed); looksWordy(rot) && rot != trimmed {
		rows = append(rows, []string{"ROT13", trunc(oneLine(rot), 70)})
	}
	// single-byte XOR brute force — report the most-printable key
	if bestKey, bestOut, ok := xorBrute(raw); ok {
		rows = append(rows, []string{fmt.Sprintf("XOR 0x%02x", bestKey), trunc(oneLine(bestOut), 70)})
	}
	if len(rows) == 0 {
		r.Note("No layer decoded to printable text (plain text, encrypted, or an unknown encoding).")
	} else {
		r.SetTable([]string{"Layer", "Decoded (preview)"}, rows)
	}
	// scan the decoded candidates for C2 markers too
	var fs []c2Finding
	fs = append(fs, scanReader(src, strings.NewReader(blob))...)
	for _, row := range rows {
		fs = append(fs, scanReader(src+"#"+row[0], strings.NewReader(row[1]))...)
	}
	// NEW: inspect the RAW decoded bytes for an embedded binary payload
	fs = append(fs, binaryPayloadFindings(trimmed, raw)...)
	for _, f := range convert(mergeFindings(fs)) {
		r.AddFinding(f)
	}
	return r
}

func rawCandidates(trimmed string, raw []byte) map[string][]byte {
	out := map[string][]byte{}
	compact := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, trimmed)
	if b, err := base64.StdEncoding.DecodeString(compact); err == nil && len(b) >= 4 {
		out["base64"] = b
	} else if b, err := base64.RawStdEncoding.DecodeString(compact); err == nil && len(b) >= 4 {
		out["base64"] = b
	}
	if b, err := hex.DecodeString(compact); err == nil && len(b) >= 4 {
		out["hex"] = b
	}
	// also inspect the literal bytes (e.g. a saved .bin pasted as-is)
	if len(raw) >= 4 {
		out["raw"] = raw
	}
	return out
}

var shellcodeSigs = []struct {
	name string
	sig  []byte
}{
	{"x64 shellcode prologue (fc 48 83 e4 f0)", []byte{0xFC, 0x48, 0x83, 0xE4, 0xF0}},
	{"x86 Metasploit stub (fc e8)", []byte{0xFC, 0xE8}},
	{"x86 GetPC/egg (e8 00 00 00 00 5b)", []byte{0xE8, 0x00, 0x00, 0x00, 0x00, 0x5B}},
	{"Syscall-stub (0f 05 / sysenter)", []byte{0x0F, 0x05}},
}

func binaryPayloadFindings(trimmed string, raw []byte) []c2Finding {
	var fs []c2Finding
	add := func(id, sev, title, detail, layer string, b []byte) {
		fs = append(fs, c2Finding{RuleID: id, Title: title, Severity: sev, Tactic: "Execution",
			Technique: "T1027", File: layer, Score: 20, Fprint: fingerprint(id, layer),
			Detail: detail, Evidence: fmt.Sprintf("%d bytes decoded; entropy=%.2f; head=%s",
				len(b), shannonEntropy(b), hexHead(b, 8))})
	}
	seen := map[string]bool{}
	for layer, b := range rawCandidates(trimmed, raw) {
		if len(b) < 4 {
			continue
		}
		switch {
		case b[0] == 0x4D && b[1] == 0x5A && !seen["PE"]:
			seen["PE"] = true
			add("BIN-PE", "critical", "Embedded Windows PE (MZ) payload",
				"Decoded bytes begin with the MZ/PE header — an executable or beacon DLL hidden in text.", layer, b)
		case b[0] == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F' && !seen["ELF"]:
			seen["ELF"] = true
			add("BIN-ELF", "high", "Embedded ELF binary payload",
				"Decoded bytes begin with the ELF magic — a Linux executable smuggled in text.", layer, b)
		case (match4(b, 0xFE, 0xED, 0xFA, 0xCE) || match4(b, 0xCA, 0xFE, 0xBA, 0xBE)) && !seen["MACHO"]:
			seen["MACHO"] = true
			add("BIN-MACHO", "high", "Embedded Mach-O binary payload",
				"Decoded bytes begin with a Mach-O magic — a macOS executable smuggled in text.", layer, b)
		}
		for _, sc := range shellcodeSigs {
			if bytesContains(b, sc.sig) && !seen[sc.name] {
				seen[sc.name] = true
				add("BIN-SHELLCODE", "critical", "Shellcode signature: "+sc.name,
					"Decoded bytes contain a known shellcode prologue/stub — likely a staged C2 payload.", layer, b)
			}
		}
		// high-entropy non-text blob = probable encrypted/packed stage
		if h := shannonEntropy(b); h >= 7.2 && !isMostlyPrintable(b) && !seen["ENC"] {
			seen["ENC"] = true
			add("BIN-ENCRYPTED", "medium", "High-entropy binary stage (encrypted/packed)",
				fmt.Sprintf("Decoded to %d non-text bytes at entropy %.2f — consistent with an encrypted or packed C2 stage.", len(b), h), layer, b)
		}
	}
	return fs
}

func match4(b []byte, a, c, d, e byte) bool {
	return len(b) >= 4 && b[0] == a && b[1] == c && b[2] == d && b[3] == e
}

func bytesContains(hay, needle []byte) bool {
	if len(needle) == 0 || len(hay) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(hay); i++ {
		ok := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func hexHead(b []byte, n int) string {
	if len(b) < n {
		n = len(b)
	}
	return hex.EncodeToString(b[:n])
}

func xorBrute(data []byte) (byte, string, bool) {
	if len(data) == 0 {
		return 0, "", false
	}
	bestScore := -1.0
	var bestKey byte
	var best string
	for k := 1; k < 256; k++ {
		out := xorBytes(data, []byte{byte(k)})
		if !isMostlyPrintable(out) {
			continue
		}
		sc := printableScore(out)
		if sc > bestScore {
			bestScore, bestKey, best = sc, byte(k), string(out)
		}
	}
	return bestKey, best, bestScore >= 0
}

func printableScore(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	n := 0
	for _, c := range b {
		if c == ' ' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			n++
		}
	}
	return float64(n) / float64(len(b))
}

func looksWordy(s string) bool { return printableScore([]byte(s)) > 0.7 }

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.TrimSpace(s)
}
