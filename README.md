<h1 align="center">🦉 OC2</h1>

<p align="center"><b>Offline C2-Framework Detector</b><br/>
scan files/profiles · decode blobs · detect embedded PE/ELF/shellcode · ATT&amp;CK · Sigma rules</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OC2/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Scan only files and systems you are authorised to assess. OC2 runs offline with no network activity. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OC2 is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OC2 hunts command-and-control artefacts in files and configs. It scans files or
directories for C2 indicators (Cobalt Strike, Sliver, Mythic and others),
decodes obfuscated / multi-layer blobs, detects embedded PE / ELF / shellcode
payloads, audits malleable C2 profiles, maps findings to MITRE ATT&CK and can
emit a Sigma-style ruleset.

---

## 💭 Why I built this

C2 payloads hide in plain sight: a base64-of-gzip-of-XOR blob in a config, a
shellcode stub appended to a document, a malleable profile that screams Cobalt
Strike if you know the fields. Spotting that by hand means peeling decode layers
and remembering every framework's tells. I wanted one offline detector that
walks a file, peels the obfuscation, recognises the embedded payload and the
framework, scores it against ATT&CK, and hands me a Sigma rule to catch it next
time. That is OC2.

---

## ✨ Features

- **Scan** a file or directory for C2 indicators
- **Multi-layer decode** of obfuscated blobs with entropy analysis
- **Embedded payload detection** — PE / ELF / shellcode stubs
- **Malleable C2 profile / config** auditing
- **Technique catalog** (searchable) and MITRE ATT&CK mapping
- **Sigma-style** detection-rule generator
- Reports: TXT / JSON / Markdown / CSV / SARIF; interactive menu + CLI
- `--scan` / `--profile` exit `3` on HIGH/CRITICAL (CI-friendly)

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OC2` from the
[v1.0 release](https://github.com/owlsecx/OC2/releases/tag/v1.0):

```bash
chmod +x OC2
./OC2
```

**From source:**

```bash
git clone https://github.com/owlsecx/OC2.git
cd OC2
go build -o OC2 .
./OC2
```

---

## 🚀 Usage

```bash
OC2                                      # interactive menu
OC2 --demo sample.bin                    # write a synthetic C2 sample
OC2 --scan ./suspect/ --json
OC2 --decode "<base64-or-hex-blob>"
OC2 --profile beacon.profile
OC2 --sigma > c2.sigma.yml
```

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
app.go
banner.go
catalog_sigma.go
cli.go
config.go
decode.go
decoders.go
doc.go
finding.go
format.go
help.go
input.go
main.go
modules.go
report.go
rulegen.go
scan.go
settings.go
ui.go
```

---

## 🔍 Transparency

OC2 is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses
only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OC2/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
