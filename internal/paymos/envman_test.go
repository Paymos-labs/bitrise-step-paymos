package paymos

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestEnvmanExporterPipesValueViaStdinOnly(t *testing.T) {
	var capturedBin string
	var capturedArgs []string
	var capturedStdin string

	exp := &EnvmanExporter{
		LookPath: func(file string) (string, error) {
			if file != "envman" {
				t.Fatalf("unexpected binary lookup: %s", file)
			}
			return "/usr/local/bin/envman", nil
		},
		LookupEnv: func(key string) (string, bool) {
			if key == "ENVMAN_ENVSTORE_PATH" {
				return "/tmp/.envstore.yml", true
			}
			return "", false
		},
		RunCmd: func(_ context.Context, bin string, args []string, stdin string) (string, error) {
			capturedBin = bin
			capturedArgs = append([]string{}, args...)
			capturedStdin = stdin
			return "", nil
		},
		Redactor: NewRedactor(),
	}

	const val = "https://pay.paymos.io/i/inv_test_123"
	if err := exp.Export(context.Background(), "PAYMOS_CHECKOUT_URL", val); err != nil {
		t.Fatalf("Export failed: %v", err)
	}
	if capturedBin != "/usr/local/bin/envman" {
		t.Fatalf("unexpected bin: %s", capturedBin)
	}
	if capturedStdin != val {
		t.Fatalf("stdin mismatch: got %q, want %q", capturedStdin, val)
	}
	for _, arg := range capturedArgs {
		if strings.Contains(arg, val) || arg == "--value" || arg == "-v" {
			t.Fatalf("value must NEVER appear in argv: %v", capturedArgs)
		}
	}
	wantArgs := "add --key PAYMOS_CHECKOUT_URL --no-expand"
	if strings.Join(capturedArgs, " ") != wantArgs {
		t.Fatalf("args = %q, want %q", strings.Join(capturedArgs, " "), wantArgs)
	}
}

func TestEnvmanExporterStandaloneSkipAndValidation(t *testing.T) {
	// Outside Bitrise (no envman, no ENVMAN_ENVSTORE_PATH): skip cleanly.
	expSkip := &EnvmanExporter{
		LookPath:  func(string) (string, error) { return "", errors.New("not found") },
		LookupEnv: func(string) (string, bool) { return "", false },
	}
	if err := expSkip.Export(context.Background(), "PAYMOS_SERVER_TIME", "1700000000"); err != nil {
		t.Fatalf("expected graceful skip when envman absent outside Bitrise, got %v", err)
	}

	// Inside Bitrise (ENVMAN_ENVSTORE_PATH set) but envman missing: fail closed.
	expMissing := &EnvmanExporter{
		LookPath: func(string) (string, error) { return "", errors.New("not found") },
		LookupEnv: func(k string) (string, bool) {
			if k == "ENVMAN_ENVSTORE_PATH" {
				return "/tmp/.envstore.yml", true
			}
			return "", false
		},
	}
	if err := expMissing.Export(context.Background(), "PAYMOS_SERVER_TIME", "1700000000"); err == nil {
		t.Fatal("expected error when ENVMAN_ENVSTORE_PATH is set without envman binary")
	}

	// Reject invalid keys, ASCII control characters, and oversized values (M4).
	if err := expSkip.Export(context.Background(), "bad-key", "val"); err == nil {
		t.Fatal("expected invalid env key to be rejected")
	}
	for _, badVal := range []string{
		"inv_1\x00evil",
		"inv_1\nINJECTED=1",
		"inv_1\rINJECTED=1",
		"inv_1\tbad",
		"inv_1\x1b[31mred",
		"inv_1\x7fdel",
		strings.Repeat("a", MaxEnvmanValueBytes+1),
	} {
		if err := expSkip.Export(context.Background(), "PAYMOS_INVOICE_ID", badVal); err == nil {
			t.Errorf("expected control/oversized output value (len=%d) to be rejected", len(badVal))
		}
	}

	// Scrub secret from envman error output.
	expErr := &EnvmanExporter{
		LookPath:  func(string) (string, error) { return "/usr/bin/envman", nil },
		LookupEnv: func(string) (string, bool) { return "", false },
		RunCmd: func(context.Context, string, []string, string) (string, error) {
			return "envman error mentioning sk_test_secret_xyz", errors.New("exit status 1")
		},
		Redactor: NewRedactor("sk_test_secret_xyz"),
	}
	err := expErr.Export(context.Background(), "PAYMOS_INVOICE_ID", "inv_1")
	if err == nil || strings.Contains(err.Error(), "sk_test_secret_xyz") {
		t.Fatalf("expected scrubbed envman error, got %v", err)
	}
}

func TestValidateSafeCheckoutURL(t *testing.T) {
	if got, err := ValidateSafeCheckoutURL("https://pay.paymos.io/i/inv_123"); err != nil || got != "https://pay.paymos.io/i/inv_123" {
		t.Fatalf("expected valid checkout URL to pass, got %q, %v", got, err)
	}
	if got, err := ValidateSafeCheckoutURL(""); err != nil || got != "" {
		t.Fatalf("expected empty checkout URL to pass, got %q, %v", got, err)
	}
	for _, bad := range []string{
		"http://pay.paymos.io/i/inv_123",
		"https://user:pass@pay.paymos.io/i/inv_123",
		"https:///i/inv_123",
		"https://pay.paymos.io/i/inv_123\nX: 1",
		"javascript:alert(1)",
	} {
		if _, err := ValidateSafeCheckoutURL(bad); err == nil {
			t.Errorf("expected ValidateSafeCheckoutURL to reject %q", bad)
		}
	}
}
