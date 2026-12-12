package paymos

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestRedactorScrubsAllPaymosAndAuthSecrets(t *testing.T) {
	const (
		rawSecret = "sk_test_superSecret99!"
		customSec = "my_custom_webhook_token_42"
	)
	r := NewRedactor(rawSecret, customSec)

	samples := []struct {
		name      string
		input     string
		forbidden []string
	}{
		{
			name:      "paymos_keys",
			input:     "keys pk_live_abc123 pk_test_def456 sk_live_ghi789 sk_test_jkl012 rk_live_mno345 rs_test_pqr678 whsec_stu901",
			forbidden: []string{"pk_live_abc123", "pk_test_def456", "sk_live_ghi789", "sk_test_jkl012", "rk_live_mno345", "rs_test_pqr678", "whsec_stu901"},
		},
		{
			name:      "hmac_and_schemes",
			input:     "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak= Bearer tok_secret_12345 Basic dXNlcjpwYXNzMTIz",
			forbidden: []string{"AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", "tok_secret_12345", "dXNlcjpwYXNzMTIz"},
		},
		{
			name:      "webhook_signature_and_v1",
			input:     "X-Webhook-Signature: t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b and v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
			forbidden: []string{"8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", "a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c"},
		},
		{
			name:      "registered_encoded_variants",
			input:     "raw=" + customSec + " url=" + url.QueryEscape(rawSecret) + " b64=" + base64.StdEncoding.EncodeToString([]byte(customSec)),
			forbidden: []string{customSec, url.QueryEscape(rawSecret), base64.StdEncoding.EncodeToString([]byte(customSec))},
		},
		{
			name:      "json_unicode_and_percent_obfuscation",
			input:     `escaped=\u0073k_test_superSecret99! pct=%77hsec_obfuscated999`,
			forbidden: []string{"superSecret99", "obfuscated999"},
		},
		{
			name:      "query_param_secret",
			input:     "https://example.invalid/hook?api_secret=topsecretvalue&ok=1",
			forbidden: []string{"topsecretvalue"},
		},
		{
			name:      "escape_smuggling_quote_hex_double_percent",
			input:     `smuggled1=sk_test_prefix\u0022suffix_leak1 smuggled2=pk_test_prefix%22suffix_leak2 smuggled3=whsec_prefix%2522suffix_leak3 hex=\x73k_test_hexsecret99 json="\"sk_test_quoted99\"" dbl=\\u0073k_test_double_esc99`,
			forbidden: []string{"suffix_leak1", "suffix_leak2", "suffix_leak3", "hexsecret99", "quoted99", "double_esc99"},
		},
		{
			name: "base64_all_encodings_and_json_escaped_secret",
			input: func() string {
				special := `sec"with\slash+?=99`
				r.Add(special)
				raw := []byte(special)
				return strings.Join([]string{
					"std=" + base64.StdEncoding.EncodeToString(raw),
					"rawstd=" + base64.RawStdEncoding.EncodeToString(raw),
					"url=" + base64.URLEncoding.EncodeToString(raw),
					"rawurl=" + base64.RawURLEncoding.EncodeToString(raw),
					`json=sec\"with\\slash+?=99`,
				}, " ")
			}(),
			forbidden: []string{
				base64.StdEncoding.EncodeToString([]byte(`sec"with\slash+?=99`)),
				base64.RawStdEncoding.EncodeToString([]byte(`sec"with\slash+?=99`)),
				base64.URLEncoding.EncodeToString([]byte(`sec"with\slash+?=99`)),
				base64.RawURLEncoding.EncodeToString([]byte(`sec"with\slash+?=99`)),
				`with\\slash`,
			},
		},
	}

	for _, tc := range samples {
		t.Run(tc.name, func(t *testing.T) {
			got := r.Scrub(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("Redactor failed to scrub %q from %q", f, got)
				}
			}
			if !strings.Contains(got, redactedToken) {
				t.Fatalf("expected %q marker in %q", redactedToken, got)
			}
		})
	}

	// Verify ANSI escapes and control characters are stripped.
	dirty := "\x1b[31merror\x1b[0m\r\nline2\x00"
	clean := r.Scrub(dirty)
	if strings.ContainsAny(clean, "\x1b\r\n\x00") {
		t.Fatalf("expected ANSI and control chars stripped, got %q", clean)
	}
	multi := r.ScrubMultiline("line1\r\nline2\x1b[32m!\x1b[0m")
	if multi != "line1\nline2!" {
		t.Fatalf("ScrubMultiline = %q, want %q", multi, "line1\nline2!")
	}
}
