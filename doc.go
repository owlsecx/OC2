// OC2 — offline C2-framework detector.
//
// Scans files and profiles for command-and-control indicators (Cobalt Strike,
// Sliver, Mythic and others), decodes obfuscated blobs, detects embedded
// PE/ELF/shellcode payloads, maps findings to MITRE ATT&CK and can emit
// Sigma-style detection rules. Offline and read-only — it makes no network calls.
//
// Author  : khaled.s.haddad
// Website : owlsec.org
// License : GPL-3.0
// Go      : 1.21+ (standard library only)
package main
