package paymos

import "testing"

func TestSigningCanonicalRules(t *testing.T) {
	// Empty body MUST produce empty string, never SHA-256("").
	const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := BodySHA256(nil); got == emptySHA256 || got != "" {
		t.Fatalf("BodySHA256(nil) = %q, must be empty string", got)
	}
	if got := BodySHA256([]byte{}); got == emptySHA256 || got != "" {
		t.Fatalf("BodySHA256(empty) = %q, must be empty string", got)
	}

	// Lowercase method is uppercased in StringToSign.
	sLower := StringToSign("1700000000", "post", "/v1/invoices", "", []byte(`{"amount":"10.00"}`))
	sUpper := StringToSign("1700000000", "POST", "/v1/invoices", "", []byte(`{"amount":"10.00"}`))
	if sLower != sUpper {
		t.Fatalf("method normalization failed:\n got %q\nwant %q", sLower, sUpper)
	}

	// Empty query and empty body produce two trailing newlines.
	emptyCanonical := StringToSign("1700000000", "GET", "/v1/invoices/inv_1", "", nil)
	wantEmptyCanonical := "1700000000\nGET\n/v1/invoices/inv_1\n\n"
	if emptyCanonical != wantEmptyCanonical {
		t.Fatalf("canonical mismatch:\n got %q\nwant %q", emptyCanonical, wantEmptyCanonical)
	}
}

func TestBuildQueryRFC3986(t *testing.T) {
	q, err := BuildQuery(map[string][]string{
		"note":       {"hello world"},
		"unreserved": {"A-Z_a-z.0~9"},
		"status":     {"underpaid", "paid", "cancelled"},
	})
	if err != nil {
		t.Fatalf("BuildQuery failed: %v", err)
	}
	want := "?note=hello%20world&status=cancelled&status=paid&status=underpaid&unreserved=A-Z_a-z.0~9"
	if q != want {
		t.Fatalf("BuildQuery = %q, want %q", q, want)
	}

	empty, err := BuildQuery(nil)
	if err != nil || empty != "" {
		t.Fatalf("BuildQuery(nil) = %q, %v", empty, err)
	}

	if _, err := BuildQuery(map[string][]string{"limit": {""}}); err == nil {
		t.Fatal("expected error for empty query value")
	}

	if got := EncodePathSegment("inv/1 2"); got != "inv%2F1%202" {
		t.Fatalf("EncodePathSegment = %q, want %q", got, "inv%2F1%202")
	}
}
