// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package urlredact

import (
	"errors"
	"testing"

	sdkurlredact "github.com/eshu-hq/eshu-sdk/collector/urlredact"
)

// TestParseErrorReasonEdgeCasesAndSDKEquivalence pins the invalid-host
// classification and byte-exact equivalence with eshu-sdk/collector/urlredact.
func TestParseErrorReasonEdgeCasesAndSDKEquivalence(t *testing.T) {
	t.Parallel()

	hostErr := errors.New("invalid host: 10.0.0.300 secret")
	if got := ParseErrorReason(hostErr); got != "invalid host" {
		t.Fatalf("ParseErrorReason(invalid host) = %q, want fixed text", got)
	}
	if got, want := ParseErrorReason(hostErr), sdkurlredact.ParseErrorReason(hostErr); got != want {
		t.Fatalf("ParseErrorReason = %q, SDK = %q", got, want)
	}

	for _, raw := range []string{
		"https://svc:pw@h.internal/tool",
		"svc:pw@h.internal:5432/tool",
		"mcp:tool/name",
		"pkg:npm/lodash@4.17.21",
		"svc:pw]x@h.internal/tool",
		"https://h.internal:badport/tool",
	} {
		if got, want := CarriesUserinfo(raw), sdkurlredact.CarriesUserinfo(raw); got != want {
			t.Fatalf("CarriesUserinfo(%q) = %v, SDK = %v", raw, got, want)
		}
		_, gotRewritten, gotErr := Authority(raw)
		_, wantRewritten, wantErr := sdkurlredact.Authority(raw)
		if gotRewritten != wantRewritten || (gotErr == nil) != (wantErr == nil) {
			t.Fatalf("Authority(%q) = (%v, %v), SDK = (%v, %v)", raw, gotRewritten, gotErr, wantRewritten, wantErr)
		}
		if gotErr != nil && gotErr.Error() != wantErr.Error() {
			t.Fatalf("Authority(%q) err = %q, SDK = %q", raw, gotErr, wantErr)
		}
	}
}
