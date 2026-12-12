package paymos

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// BodySHA256 computes the canonical Paymos body hash component for request signing.
// Per the Paymos conformance contract, an empty request body hashes to the empty
// string "" — never sha256("") = e3b0c442...
func BodySHA256(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// StringToSign builds the canonical Paymos API signing payload:
//
//	{timestamp}\n{UPPER_METHOD}\n{path}\n{query}\n{body_sha256_or_empty}
func StringToSign(timestamp, method, path, query string, body []byte) string {
	return timestamp + "\n" + strings.ToUpper(method) + "\n" + path + "\n" + query + "\n" + BodySHA256(body)
}

// SignRequest computes Base64(HMAC-SHA256(apiSecret, canonical)).
func SignRequest(apiSecret, canonical string) string {
	mac := hmac.New(sha256.New, []byte(apiSecret))
	_, _ = mac.Write([]byte(canonical))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// AuthorizationHeader builds the canonical Paymos Authorization header:
//
//	HMAC-SHA256 {apiKey}:{base64Signature}
func AuthorizationHeader(apiKey, apiSecret, timestamp, method, path, query string, body []byte) string {
	sig := SignRequest(apiSecret, StringToSign(timestamp, method, path, query, body))
	return "HMAC-SHA256 " + apiKey + ":" + sig
}

// EncodePathSegment encodes a single URL path segment using RFC 3986 escaping.
func EncodePathSegment(value string) string {
	return url.PathEscape(value)
}

// BuildQuery builds an RFC 3986 canonical query string with sorted keys and sorted
// repeated values, prefixed with "?" when non-empty.
func BuildQuery(params map[string][]string) (string, error) {
	if len(params) == 0 {
		return "", nil
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0)
	for _, k := range keys {
		rawVals := params[k]
		if len(rawVals) == 0 {
			continue
		}
		vals := make([]string, len(rawVals))
		copy(vals, rawVals)
		sort.Strings(vals)
		for _, v := range vals {
			if v == "" {
				return "", fmt.Errorf("query parameter %q cannot contain an empty value", k)
			}
			parts = append(parts, rfc3986Encode(k)+"="+rfc3986Encode(v))
		}
	}
	if len(parts) == 0 {
		return "", nil
	}
	return "?" + strings.Join(parts, "&"), nil
}

// rfc3986Encode percent-encodes everything outside RFC 3986 unreserved characters
// (ALPHA / DIGIT / "-" / "." / "_" / "~").
func rfc3986Encode(s string) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexUpper[c>>4])
			b.WriteByte(hexUpper[c&0x0f])
		}
	}
	return b.String()
}
