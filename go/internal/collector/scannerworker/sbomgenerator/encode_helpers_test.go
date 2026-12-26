// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sbomgenerator

import (
	"errors"
	"testing"
)

// TestMergeContractPayloadNoErrorEdges proves an encoding failure leaves the
// payload untouched, an existing key is never overwritten, and a new key is
// merged in.
func TestMergeContractPayloadNoErrorEdges(t *testing.T) {
	t.Parallel()

	payload := map[string]any{"keep": "original"}
	mergeContractPayloadNoError(payload, func() (map[string]any, error) {
		return nil, errors.New("encode boom")
	})
	if len(payload) != 1 || payload["keep"] != "original" {
		t.Fatalf("payload = %v, want the encode failure to leave it untouched", payload)
	}

	mergeContractPayloadNoError(payload, func() (map[string]any, error) {
		return map[string]any{"keep": "overwrite", "added": "new"}, nil
	})
	if payload["keep"] != "original" || payload["added"] != "new" {
		t.Fatalf("payload = %v, want the existing key kept and the new key merged", payload)
	}
}
