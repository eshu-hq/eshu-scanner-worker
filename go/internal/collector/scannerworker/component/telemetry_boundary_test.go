// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package component

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	otelExporterImportRoot = "go.opentelemetry.io/otel/exporters"
	otelSDKTraceImport     = "go.opentelemetry.io/otel/sdk/trace"
	otelSDKMetricImport    = "go.opentelemetry.io/otel/sdk/metric"
	logrImportRoot         = "github.com/go-logr/logr"
)

func moduleRootDir(t *testing.T) string {
	t.Helper()

	cmd := exec.Command("go", "env", "GOMOD")
	cmd.Env = append(cmd.Environ(), "GOWORK=off")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go env GOMOD: %v", err)
	}
	gomod := strings.TrimSpace(string(out))
	if gomod == "" || gomod == os.DevNull {
		t.Fatal("not inside a Go module")
	}
	return filepath.Dir(gomod)
}

func checkOTELBoundarySource(relPath string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", relPath, err)
	}

	var (
		violations   []string
		traceAliases = map[string]bool{}
		metricAlias  = map[string]bool{}
		dotTrace     bool
		dotMetric    bool
	)

	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		pos := fset.Position(imp.Pos())
		if path == otelExporterImportRoot || strings.HasPrefix(path, otelExporterImportRoot+"/") {
			violations = append(violations, fmt.Sprintf("%s:%d: forbidden direct OTel exporter import %q (use github.com/eshu-hq/eshu-sdk/otel)", relPath, pos.Line, path))
		}
		if path == logrImportRoot || strings.HasPrefix(path, logrImportRoot+"/") {
			violations = append(violations, fmt.Sprintf("%s:%d: forbidden direct logr import %q (use github.com/eshu-hq/eshu-sdk/otel)", relPath, pos.Line, path))
		}

		localName := ""
		if imp.Name != nil {
			localName = imp.Name.Name
		}
		switch path {
		case otelSDKTraceImport:
			switch localName {
			case "_":
			case ".":
				dotTrace = true
			case "":
				traceAliases["trace"] = true
			default:
				traceAliases[localName] = true
			}
		case otelSDKMetricImport:
			switch localName {
			case "_":
			case ".":
				dotMetric = true
			case "":
				metricAlias["metric"] = true
			default:
				metricAlias[localName] = true
			}
		}
	}

	if len(traceAliases) == 0 && len(metricAlias) == 0 && !dotTrace && !dotMetric {
		return violations, nil
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			id, ok := node.X.(*ast.Ident)
			if !ok {
				return true
			}
			pos := fset.Position(node.Pos())
			if traceAliases[id.Name] && node.Sel.Name == "NewTracerProvider" {
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden direct %s.NewTracerProvider (use github.com/eshu-hq/eshu-sdk/otel)", relPath, pos.Line, id.Name))
			}
			if metricAlias[id.Name] && node.Sel.Name == "NewMeterProvider" {
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden direct %s.NewMeterProvider (use github.com/eshu-hq/eshu-sdk/otel)", relPath, pos.Line, id.Name))
			}
		case *ast.Ident:
			pos := fset.Position(node.Pos())
			if dotTrace && node.Name == "NewTracerProvider" {
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden direct dot-imported NewTracerProvider (use github.com/eshu-hq/eshu-sdk/otel)", relPath, pos.Line))
			}
			if dotMetric && node.Name == "NewMeterProvider" {
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden direct dot-imported NewMeterProvider (use github.com/eshu-hq/eshu-sdk/otel)", relPath, pos.Line))
			}
		}
		return true
	})

	return violations, nil
}

// TestOTELSDKBoundaryForbidsDirectExportersAndProviders enforces that all
// non-test packages in eshu-scanner-worker route OpenTelemetry bootstrap and
// error silencing through github.com/eshu-hq/eshu-sdk/otel instead of importing
// go.opentelemetry.io/otel/exporters/..., importing github.com/go-logr/logr, or
// constructing sdktrace.NewTracerProvider / sdkmetric.NewMeterProvider directly.
func TestOTELSDKBoundaryForbidsDirectExportersAndProviders(t *testing.T) {
	t.Parallel()

	root := moduleRootDir(t)
	var (
		scanned      int
		sawTelemetry bool
		violations   []string
	)

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "go/internal/collector/scannerworker/component/telemetry.go" {
			sawTelemetry = true
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		found, err := checkOTELBoundarySource(rel, raw)
		if err != nil {
			return err
		}
		scanned++
		violations = append(violations, found...)
		return nil
	})
	if err != nil {
		t.Fatalf("walk module sources: %v", err)
	}
	if scanned == 0 || !sawTelemetry {
		t.Fatalf("boundary scan incomplete: scanned=%d sawTelemetry=%t", scanned, sawTelemetry)
	}
	if len(violations) > 0 {
		t.Fatalf("OTEL SDK boundary violations:\n%s", strings.Join(violations, "\n"))
	}
}

// TestOTELSDKBoundaryDetector proves the AST guard catches forbidden direct
// exporter imports, logr imports, and direct SDK provider construction while
// allowing canonical eshu-sdk/otel usage and type-only sdktrace seams.
func TestOTELSDKBoundaryDetector(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		src       string
		wantMatch string
	}{
		{
			name:      "direct_otlp_trace_exporter",
			src:       "package p\nimport _ \"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc\"\n",
			wantMatch: "forbidden direct OTel exporter import",
		},
		{
			name:      "direct_prometheus_exporter",
			src:       "package p\nimport _ \"go.opentelemetry.io/otel/exporters/prometheus\"\n",
			wantMatch: "forbidden direct OTel exporter import",
		},
		{
			name:      "direct_logr_import",
			src:       "package p\nimport _ \"github.com/go-logr/logr\"\n",
			wantMatch: "forbidden direct logr import",
		},
		{
			name: "aliased_sdktrace_new_tracer_provider",
			src: `package p
import sdktrace "go.opentelemetry.io/otel/sdk/trace"
func f() { _ = sdktrace.NewTracerProvider() }
`,
			wantMatch: "forbidden direct sdktrace.NewTracerProvider",
		},
		{
			name: "default_sdktrace_new_tracer_provider",
			src: `package p
import "go.opentelemetry.io/otel/sdk/trace"
func f() { _ = trace.NewTracerProvider() }
`,
			wantMatch: "forbidden direct trace.NewTracerProvider",
		},
		{
			name: "dot_sdktrace_new_tracer_provider",
			src: `package p
import . "go.opentelemetry.io/otel/sdk/trace"
func f() { _ = NewTracerProvider() }
`,
			wantMatch: "forbidden direct dot-imported NewTracerProvider",
		},
		{
			name: "aliased_sdkmetric_new_meter_provider",
			src: `package p
import sdkmetric "go.opentelemetry.io/otel/sdk/metric"
func f() { _ = sdkmetric.NewMeterProvider() }
`,
			wantMatch: "forbidden direct sdkmetric.NewMeterProvider",
		},
		{
			name: "default_sdkmetric_new_meter_provider",
			src: `package p
import "go.opentelemetry.io/otel/sdk/metric"
func f() { _ = metric.NewMeterProvider() }
`,
			wantMatch: "forbidden direct metric.NewMeterProvider",
		},
		{
			name: "dot_sdkmetric_new_meter_provider",
			src: `package p
import . "go.opentelemetry.io/otel/sdk/metric"
func f() { _ = NewMeterProvider() }
`,
			wantMatch: "forbidden direct dot-imported NewMeterProvider",
		},
		{
			name: "allowed_sdkotel_and_span_processor_type",
			src: `package p
import (
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"go.opentelemetry.io/otel/metric/noop"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)
func f(sp sdktrace.SpanProcessor) {
	sdkotel.SilenceOTELGlobals(nil)
	_ = noop.NewMeterProvider()
	_ = sp
}
`,
			wantMatch: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := checkOTELBoundarySource("synthetic.go", []byte(tc.src))
			if err != nil {
				t.Fatalf("checkOTELBoundarySource() error = %v", err)
			}
			if tc.wantMatch == "" {
				if len(got) != 0 {
					t.Fatalf("violations = %v, want none", got)
				}
				return
			}
			joined := strings.Join(got, "\n")
			if !strings.Contains(joined, tc.wantMatch) {
				t.Fatalf("violations = %q, want substring %q", joined, tc.wantMatch)
			}
		})
	}
}
