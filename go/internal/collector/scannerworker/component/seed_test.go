// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package component

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	sdkseed "github.com/eshu-hq/eshu-sdk/collector/seed"
	"gopkg.in/yaml.v3"
)

// TestSeedWritesCollectorAndCoreManifest proves seeding with the image ref
// eshu core pins writes an executable collector and a manifest.yaml that is
// byte-identical to core's manifest, so core admission (VerifySeededArtifact)
// accepts it. Re-seeding repairs mode drift.
func TestSeedWritesCollectorAndCoreManifest(t *testing.T) {
	t.Parallel()

	golden, err := os.ReadFile(filepath.Join("testdata", "manifests", "os_package_extraction.manifest.yaml"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	var core conformance.Manifest
	if err := yaml.Unmarshal(golden, &core); err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	dest := filepath.Join(t.TempDir(), "runtime")
	args := []string{"--dest", dest, "--image-ref=" + core.Spec.Artifacts[0].Image}
	if err := Seed(IDOSRuntime, args); err != nil {
		t.Fatalf("Seed() error = %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "manifest.yaml"))
	if err != nil || !bytes.Equal(got, golden) {
		t.Fatalf("seeded manifest differs from core golden (err=%v):\n%s", err, got)
	}
	collector := filepath.Join(dest, "collector")
	if err := os.Chmod(collector, 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if err := Seed(IDOSRuntime, args); err != nil {
		t.Fatalf("re-Seed() error = %v", err)
	}
	info, err := os.Stat(collector)
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("collector mode = %v, %v, want 0755 after re-seed", info.Mode().Perm(), err)
	}
}

// TestSeedFailsClosedWritingNothing proves every argument or image-ref defect
// errors before anything is written, and errors never echo the rejected
// value.
func TestSeedFailsClosedWritingNothing(t *testing.T) {
	t.Parallel()

	digest := strings.Repeat("a", 64)
	good := "ghcr.io/eshu-hq/scanner-osruntime@sha256:" + digest
	cases := map[string]struct {
		id   string
		args func(dest string) []string
	}{
		"unknown component": {id: "eshu.scanner.nope", args: func(d string) []string { return []string{"--dest", d, "--image-ref", good} }},
		"unknown flag":      {id: IDOSRuntime, args: func(d string) []string { return []string{"--dest", d, "--image-ref", good, "--force"} }},
		"dest needs value":  {id: IDOSRuntime, args: func(string) []string { return []string{"--image-ref", good, "--dest"} }},
		"ref needs value":   {id: IDOSRuntime, args: func(d string) []string { return []string{"--dest", d, "--image-ref"} }},
		"missing dest":      {id: IDOSRuntime, args: func(string) []string { return []string{"--image-ref", good} }},
		"missing ref":       {id: IDOSRuntime, args: func(d string) []string { return []string{"--dest", d} }},
		"foreign component": {id: IDOSRuntime, args: func(d string) []string {
			return []string{"--dest", d, "--image-ref", "ghcr.io/eshu-hq/scanner-image@sha256:" + digest}
		}},
		"short digest": {id: IDOSRuntime, args: func(d string) []string { return []string{"--dest", d, "--image-ref", good[:len(good)-1]} }},
		"uppercase digest": {id: IDOSRuntime, args: func(d string) []string {
			return []string{"--dest", d, "--image-ref", strings.ToUpper(good[:len(good)-64]) + strings.Repeat("A", 64)}
		}},
		"non-hex digest": {id: IDOSRuntime, args: func(d string) []string { return []string{"--dest", d, "--image-ref", good[:len(good)-1] + "g"} }},
	}
	for name, tc := range cases {
		dest := filepath.Join(t.TempDir(), "runtime")
		args := tc.args(dest)
		err := Seed(tc.id, args)
		if err == nil {
			t.Fatalf("%s: Seed() error = nil, want rejection", name)
		}
		if strings.Contains(err.Error(), digest) || strings.Contains(err.Error(), dest) {
			t.Fatalf("%s: error %q echoes the rejected value", name, err)
		}
		if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
			t.Fatalf("%s: Seed() wrote %s before failing", name, dest)
		}
	}
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	unwritable := filepath.Join(blocked, "runtime")
	if err := Seed(IDOSRuntime, []string{"--dest", unwritable, "--image-ref", good}); err == nil {
		t.Fatal("Seed(unwritable dest) error = nil, want rejection")
	} else if strings.Contains(err.Error(), unwritable) || strings.Contains(err.Error(), blocked) || strings.Contains(err.Error(), string(filepath.Separator)) || strings.Contains(err.Error(), digest) {
		t.Fatalf("Seed(unwritable dest): error %q echoes path or image digest", err)
	}
}

// TestSeedWriteFailuresAndFlagForms proves Seed reports a blocked collector
// or manifest path, accepts the --flag=value form, and the analyzer kind
// table rejects kinds with no component.
func TestSeedWriteFailuresAndFlagForms(t *testing.T) {
	t.Parallel()

	digest := strings.Repeat("c", 64)
	ref := "ghcr.io/eshu-hq/scanner-osruntime@sha256:" + digest
	for _, blocked := range []string{"collector", "manifest.yaml"} {
		dest := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dest, blocked, "x"), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		err := Seed(IDOSRuntime, []string{"--dest=" + dest, "--image-ref", ref})
		if err == nil {
			t.Fatalf("Seed(blocked %s) error = nil, want rejection", blocked)
		}
		if strings.Contains(err.Error(), dest) || strings.Contains(err.Error(), string(filepath.Separator)) || strings.Contains(err.Error(), digest) {
			t.Fatalf("Seed(blocked %s): error %q echoes path or image digest", blocked, err)
		}
	}
	if _, err := emittedKinds("no_such_analyzer"); err == nil {
		t.Fatal("emittedKinds(unknown) error = nil")
	}
}

// TestSeedMatchesSDKManifestStampingAndInstall proves Seed produces byte-exact
// manifest and binary artifacts matching eshu-sdk/collector/seed.ManifestFor +
// seed.Install.
func TestSeedMatchesSDKManifestStampingAndInstall(t *testing.T) {
	t.Parallel()

	baseManifest, err := ManifestFor("os_package_extraction")
	if err != nil {
		t.Fatalf("ManifestFor: %v", err)
	}
	baseYAML, err := yaml.Marshal(baseManifest)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	ref := "ghcr.io/eshu-hq/scanner-osruntime@sha256:" + strings.Repeat("d", 64)
	sdkManifest, err := sdkseed.ManifestFor(baseYAML, ref)
	if err != nil {
		t.Fatalf("sdkseed.ManifestFor: %v", err)
	}

	seedDest := filepath.Join(t.TempDir(), "seeded")
	if err := Seed(IDOSRuntime, []string{"--dest", seedDest, "--image-ref", ref}); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	manifestPath := filepath.Join(seedDest, "manifest.yaml")
	gotManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read seeded manifest: %v", err)
	}
	if !bytes.Equal(gotManifest, sdkManifest) {
		t.Fatalf("seeded manifest differs from sdkseed.ManifestFor:\ngot:\n%s\nwant:\n%s", gotManifest, sdkManifest)
	}
	manifestInfo, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatalf("stat seeded manifest: %v", err)
	}
	if manifestInfo.Mode().Perm() != 0o644 {
		t.Fatalf("manifest mode = %v, want 0644", manifestInfo.Mode().Perm())
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	wantBin, err := os.ReadFile(executable)
	if err != nil {
		t.Fatalf("read running executable: %v", err)
	}
	collectorPath := filepath.Join(seedDest, "collector")
	gotBin, err := os.ReadFile(collectorPath)
	if err != nil {
		t.Fatalf("read seeded collector: %v", err)
	}
	if !bytes.Equal(gotBin, wantBin) {
		t.Fatalf("seeded collector binary differs from running executable (got %d bytes, want %d bytes)", len(gotBin), len(wantBin))
	}
	collectorInfo, err := os.Stat(collectorPath)
	if err != nil {
		t.Fatalf("stat seeded collector: %v", err)
	}
	if collectorInfo.Mode().Perm() != 0o755 {
		t.Fatalf("collector mode = %v, want 0755", collectorInfo.Mode().Perm())
	}
}
