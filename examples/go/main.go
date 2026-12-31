// go run . DIR    (qrpscan on the PATH: cargo install qrpscan)
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
)

type row struct {
	Path, Algorithm, Use string
	Line                 int
}

type result struct {
	Evidence     json.RawMessage
	Symmetric    struct{ Places []row }
	FilesRead    []string `json:"files_read"`
	FilesPresent int      `json:"files_present"`
}

func main() {
	dir, err := os.MkdirTemp("", "qrpscan")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "result.json")
	// Exit 0: the scan finished. Anything else: there is no result.
	if msg, err := exec.Command("qrpscan", "scan", os.Args[1], "--out", out).CombinedOutput(); err != nil {
		log.Fatalf("qrpscan: %v: %s", err, msg)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		log.Fatal(err)
	}
	var r result
	if err := json.Unmarshal(data, &r); err != nil {
		log.Fatal(err)
	}
	var sections map[string][]row
	if err := json.Unmarshal(r.Evidence, &sections); err != nil {
		log.Fatal(err)
	}
	sections["symmetric"] = r.Symmetric.Places
	for _, rows := range sections {
		for _, p := range rows {
			if p.Use == "use" {
				fmt.Printf("%s:%d %s\n", p.Path, p.Line, p.Algorithm)
			}
		}
	}
	fmt.Printf("read %d of %d files\n", len(r.FilesRead), r.FilesPresent)
}
