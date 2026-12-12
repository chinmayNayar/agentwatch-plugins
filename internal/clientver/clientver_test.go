package clientver

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestParse(t *testing.T) {
	cases := map[string]string{
		"2.1.330 (Claude Code)\n":   "2.1.330",
		"codex-cli 0.64.1":          "0.64.1",
		"GitHub Copilot CLI 1.2.3.": "1.2.3",
		"3.19.7\nabc123\narm64\n":   "3.19.7",
		"no version here":           "",
		"":                          "",
	}
	for in, want := range cases {
		if got := Parse(in); got != want {
			t.Errorf("Parse(%q)=%q want %q", in, got, want)
		}
	}
}

func TestDetectUsesPayloadVersionThenCLIAndCaches(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stub")
	}
	t.Setenv("AGENTWATCH_HOME", filepath.Join(t.TempDir(), ".aw"))
	bin := t.TempDir()
	stub := filepath.Join(bin, "claude")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\necho '2.1.330 (Claude Code)'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if v := Detect("claude-code"); v != "2.1.330" {
		t.Fatalf("cli: %q", v)
	}
	_ = os.Remove(stub) // cached: no second run needed
	if v := Detect("claude-code"); v != "2.1.330" {
		t.Fatalf("cache: %q", v)
	}
	Record("cursor", "3.19.7")
	if v := Detect("cursor"); v != "3.19.7" {
		t.Fatalf("payload version: %q", v)
	}
	if v := Detect("codex"); v != "" {
		t.Fatalf("no codex on PATH: %q", v)
	}
}
