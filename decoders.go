package main

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// tryBase64 decodes a base64 token if it looks like one.
func tryBase64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 8 || len(s)%4 != 0 {
		// try standard anyway with padding tolerance
	}
	for _, dec := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := dec.DecodeString(s); err == nil && len(b) > 0 && isMostlyPrintable(b) {
			return string(b), true
		}
	}
	return "", false
}

// tryBase64UTF16 decodes PowerShell -EncodedCommand (UTF-16LE base64).
func tryBase64UTF16(s string) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) < 2 {
		return "", false
	}
	// strip UTF-16LE: take every other byte
	var out []byte
	for i := 0; i+1 < len(b); i += 2 {
		if b[i+1] == 0 {
			out = append(out, b[i])
		}
	}
	if len(out) > 0 && isMostlyPrintable(out) {
		return string(out), true
	}
	return "", false
}

// isMostlyPrintable reports whether a buffer is mostly printable ASCII.
func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	for _, c := range b {
		if (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(b)) > 0.85
}

// hexDecodeStr decodes a hex string if valid.
func hexDecodeStr(s string) (string, bool) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "0x", "")
	s = strings.ReplaceAll(s, " ", "")
	if len(s) == 0 || len(s)%2 != 0 {
		return "", false
	}
	b, err := hex.DecodeString(s)
	if err != nil || !isMostlyPrintable(b) {
		return "", false
	}
	return string(b), true
}

// rot13 applies the classic ROT13 substitution.
func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

// xorBytes XORs a buffer with a repeating key (lab decode helper).
func xorBytes(data, key []byte) []byte {
	if len(key) == 0 {
		return data
	}
	out := make([]byte, len(data))
	for i := range data {
		out[i] = data[i] ^ key[i%len(key)]
	}
	return out
}
