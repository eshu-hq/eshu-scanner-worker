// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package urlredact

import (
	"net/url"

	sdkurlredact "github.com/eshu-hq/eshu-sdk/collector/urlredact"
)

// Authority parses value into the URL whose authority component answers "does
// this carry userinfo", and reports whether value had to be rewritten to get
// an authority at all. Errors never repeat value. Delegates to
// eshu-sdk/collector/urlredact.Authority.
func Authority(value string) (parsed *url.URL, rewritten bool, err error) {
	return sdkurlredact.Authority(value)
}

// CarriesUserinfo reports whether value embeds a credential in userinfo
// position under any reading net/url accepts, failing closed on unparseable
// input. Delegates to eshu-sdk/collector/urlredact.CarriesUserinfo.
func CarriesUserinfo(value string) bool {
	return sdkurlredact.CarriesUserinfo(value)
}

// ParseErrorReason returns the reason half of a net/url parse failure as text
// that carries none of the parsed input. Delegates to
// eshu-sdk/collector/urlredact.ParseErrorReason.
func ParseErrorReason(err error) string {
	return sdkurlredact.ParseErrorReason(err)
}
