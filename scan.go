package main

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
)

func scanOne(path string) ([]c2Finding, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > int64(CFG.MaxBytes) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return scanReader(filepath.Base(path), io.LimitReader(f, int64(CFG.MaxBytes))), nil
	}
	return scanFile(path)
}

func scanTarget(path string) (*Report, int, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, 0, err
	}
	var all []c2Finding
	scanned := 0
	addIOC := func(src, text string) {
		ips, urls, emails, paths := extractIOCs(text)
		all = append(all, iocsToFindings(src, ips, urls, emails, paths)...)
	}
	if fi.IsDir() {
		filepath.Walk(path, func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			if info.Size() > int64(CFG.MaxBytes) || scanned >= 5000 {
				return nil
			}
			fs, e := scanOne(p)
			if e == nil {
				all = append(all, fs...)
				if b, err := os.ReadFile(p); err == nil && int64(len(b)) <= int64(CFG.MaxBytes) {
					addIOC(filepath.Base(p), string(b))
				}
				scanned++
			}
			return nil
		})
	} else {
		fs, e := scanOne(path)
		if e != nil {
			return nil, 0, e
		}
		all = append(all, fs...)
		if b, err := os.ReadFile(path); err == nil {
			addIOC(filepath.Base(path), string(b))
		}
		scanned = 1
	}
	all = mergeFindings(all)
	r := report("C2 Indicator Scan", path, all, func(r *Report) {
		r.AddHL("Files scanned", strconv.Itoa(scanned))
		r.Add("Signatures", strconv.Itoa(countMarkers()))
	})
	return r, scanned, nil
}

func countMarkers() int { return len(buildMarkers()) }
