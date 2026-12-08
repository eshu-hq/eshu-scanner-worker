// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package goreachability

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-scanner-worker/go/internal/collector/scannerworker"
)

// modeRecorder is a shell fragment for a fake scan child. At exec time it
// appends the call, directory, whole environment, and the telemetry mode file
// content found through each config base its env names to the log. A missing
// mode file records a MISSING marker, so a run without the seed fails here
// instead of passing silently.
//
// x/telemetry only detaches its Setsid crash-monitor sidecar when the mode it
// reads at startup is not off (start.go: parent returns early on mode ==
// "off"; start_posix.go: daemonizePosix sets Setsid). A fake that observes the
// mode as off therefore proves its real counterpart spawns zero detached
// sidecars, without ever counting processes.
func modeRecorder(tag, log string) string {
	return "{ printf 'CALL %s\\n' \"$*\"; printf 'DIR %s\\n' \"$PWD\"; /usr/bin/env | /usr/bin/sed 's/^/ENV /'; " +
		"for base in \"$XDG_CONFIG_HOME\" \"$HOME/Library/Application Support\"; do " +
		"if [ -f \"$base/go/telemetry/mode\" ]; then " +
		"printf 'MODE|" + tag + "|%s|%s\\n' \"$base\" \"$(/bin/cat \"$base/go/telemetry/mode\")\"; " +
		"else printf 'MODE|" + tag + "|%s|MISSING\\n' \"$base\"; fi; done; } >> " + log + "\n" +
		"PATH=/usr/bin:/bin\nexport PATH\n"
}

// modeProbeToolchain builds a fake toolchain whose govulncheck replays the
// recorded fixture and whose go lists nothing, with both fakes recording the
// telemetry mode they observe at exec time.
func modeProbeToolchain(t *testing.T) (Toolchain, string) {
	t.Helper()

	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	govulncheck := filepath.Join(dir, "govulncheck")
	writeExecutable(t, govulncheck, "#!/bin/sh\n"+modeRecorder("GVC", log)+"cat "+fixturePath(t, "xtext_v0_3_5_symbol_source.jsonl")+"\n")
	goRoot := filepath.Join(dir, "goroot")
	if err := os.MkdirAll(filepath.Join(goRoot, "bin"), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	writeExecutable(t, filepath.Join(goRoot, "bin", "go"), "#!/bin/sh\n"+modeRecorder("GO", log)+"\n")
	return Toolchain{GoRoot: goRoot, Govulncheck: govulncheck}, log
}

// TestScanChildrenObserveTelemetryOff proves the causal precondition for zero
// telemetry sidecars: govulncheck and go list, run with exactly the scan child
// environment, both resolve the seeded mode file as off through the config
// locations os.UserConfigDir names (XDG_CONFIG_HOME on linux, Library/
// Application Support on darwin). x/telemetry starts its Setsid sidecar only
// when the observed mode is not off, so off here proves no scan child can
// detach one, without census, sleep, or zombie polling.
func TestScanChildrenObserveTelemetryOff(t *testing.T) {
	t.Parallel()

	toolchain, log := modeProbeToolchain(t)
	input := stageInput(t, "go.mod")
	outcome, err := runStage(t, toolchain, input, nil)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if outcome.ModulesAnalyzed != 1 {
		t.Fatalf("ModulesAnalyzed = %d, want 1: the scan and its cgo probe must both run", outcome.ModulesAnalyzed)
	}
	raw := readLog(t, log)

	var env []string
	modes := make(map[string]map[string]string)
	sawCall := map[string]bool{}
	for line := range strings.Lines(raw) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ENV "):
			env = append(env, strings.TrimPrefix(line, "ENV "))
		case strings.HasPrefix(line, "MODE|"):
			parts := strings.SplitN(line, "|", 4)
			if len(parts) != 4 {
				t.Fatalf("malformed mode record %q in:\n%s", line, raw)
			}
			sawCall[parts[1]] = true
			if modes[parts[1]] == nil {
				modes[parts[1]] = make(map[string]string)
			}
			modes[parts[1]][parts[2]] = parts[3]
		}
	}
	if !sawCall["GVC"] || !sawCall["GO"] {
		t.Fatalf("calls = %v, want both govulncheck and go list to run:\n%s", sawCall, raw)
	}

	home := filepath.Join(input.ScratchDir, "scan-home")
	for _, want := range []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home, "GOTELEMETRY=off"} {
		if !slices.Contains(env, want) {
			t.Errorf("child env lacks %q:\n%q", want, env)
		}
	}
	if got := envValue(env, "XDG_CONFIG_HOME"); got != home {
		t.Errorf("XDG_CONFIG_HOME = %q, want the isolated %q, never host config", got, home)
	}

	for _, tag := range []string{"GVC", "GO"} {
		for _, base := range []string{home, filepath.Join(home, "Library", "Application Support")} {
			content, ok := modes[tag][base]
			if !ok {
				t.Errorf("%s recorded no mode for %q:\n%s", tag, base, raw)
				continue
			}
			if strings.TrimSpace(content) != "off" {
				t.Errorf("%s mode at %q = %q, want off (MISSING fails closed):\n%s", tag, base, content, raw)
			}
		}
	}
}

// TestRealGoTelemetryReportsOff runs the host go binary with exactly the scan
// child environment and asserts it reports telemetry off. The real binary
// resolves the mode through os.UserConfigDir, so off here proves the seeded
// file covers the true lookup path; with mode off x/telemetry never reaches
// startChild, so zero Setsid sidecars follow. It skips cleanly with no host
// toolchain.
func TestRealGoTelemetryReportsOff(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no host go toolchain")
	}
	scratch := t.TempDir()
	for _, dir := range []string{"scan-home", "scan-tmp"} {
		if err := os.MkdirAll(filepath.Join(scratch, dir), 0o700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
	}
	if err := seedGoTelemetryMode(scratch); err != nil {
		t.Fatalf("seedGoTelemetryMode() error = %v", err)
	}
	toolchain := Toolchain{GoRoot: hostGoRoot(t)}
	env := scanEnvironment(toolchain, filepath.Join(scratch, "modcache"), filepath.Join(scratch, "buildcache"), scratch, nil)
	cmd := exec.Command(filepath.Join(toolchain.GoRoot, "bin", "go"), "telemetry") // #nosec G204 -- the test's own toolchain, fixed arguments
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go telemetry: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "off" {
		t.Fatalf("go telemetry = %q, want off with exactly the scan child env", got)
	}
	if raw, err := os.ReadFile(filepath.Join(scratch, "scan-home", "go", "telemetry", "mode")); err != nil || strings.TrimSpace(string(raw)) != "off" {
		t.Fatalf("seeded mode = %q, err = %v, want off", raw, err)
	}
}

// TestTelemetrySeedFailureFailsClosed blocks the mode-file write and proves
// the scan fails before any child starts, with the same retryable class as an
// unopenable scratch directory.
func TestTelemetrySeedFailureFailsClosed(t *testing.T) {
	t.Parallel()

	toolchain, log := modeProbeToolchain(t)
	input := stageInput(t, "go.mod")
	block := filepath.Join(input.ScratchDir, "scan-home", "go", "telemetry", "mode")
	if err := os.MkdirAll(block, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if _, err := runStage(t, toolchain, input, nil); err == nil {
		t.Fatal("Run() error = nil, want the seed failure to fail closed")
	} else {
		wantFailure(t, err, scannerworker.FailureClassSourceUnavailable, true)
	}
	if _, statErr := os.Stat(log); !os.IsNotExist(statErr) {
		t.Fatal("a failed seed started a child")
	}
}

// envValue returns the value of one NAME=value entry.
func envValue(env []string, name string) string {
	for _, entry := range env {
		if value, ok := strings.CutPrefix(entry, name+"="); ok {
			return value
		}
	}
	return ""
}
