package main

import (
	"path/filepath"
	"strconv"
)

const (
	appName    = "OC2"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "Command-and-Control Framework Detector"
	appModules = "Scan │ Decode │ Profile Audit │ Catalog │ Sigma"
	bannerWord = "OC2"
)

type Config struct {
	Rows       int    `json:"table_rows"`
	MaxBytes   int    `json:"max_scan_bytes"`
	SaveDir    string `json:"save_dir"`
	Clipboard  bool   `json:"clipboard"`
	MaxHistory int    `json:"max_history"`
	UTC        bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Rows: 100, MaxBytes: 8 << 20, SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() {
	c.Rows = max(10, min(c.Rows, 5000))
	c.MaxBytes = max(64<<10, min(c.MaxBytes, 256<<20))
}

func toolSettings() []setting {
	return []setting{
		{"Rows in tables", func() string { return strconv.Itoa(CFG.Rows) }, func() {
			CFG.Rows = askInt("Rows in tables", CFG.Rows, 10, 5000)
		}},
		{"Max scan bytes / file", func() string { return humanBytes(float64(CFG.MaxBytes)) }, func() {
			CFG.MaxBytes = askInt("Max scan bytes per file", CFG.MaxBytes, 64<<10, 256<<20)
		}},
	}
}
