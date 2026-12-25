// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package urlredact forwards authority and userinfo redaction checks to the
// published github.com/eshu-hq/eshu-sdk/collector/urlredact package so
// scanner-side sanitizers share one Authority, CarriesUserinfo, and
// ParseErrorReason contract with the SDK and CLI.
package urlredact
