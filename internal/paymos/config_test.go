package paymos

import (
	"errors"
	"testing"
)

func TestValidateSandboxCredentialsFailClosed(t *testing.T) {
	if err := ValidateSandboxCredentials("pk_test_valid123", "sk_test_secret456"); err != nil {
		t.Fatalf("expected valid sandbox credentials to pass, got %v", err)
	}

	badPairs := []struct {
		name   string
		key    string
		secret string
		secErr bool
	}{
		{"live_pk", "pk_live_123456", "sk_test_123456", true},
		{"live_sk", "pk_test_123456", "sk_live_123456", true},
		{"live_both", "pk_live_123456", "sk_live_123456", true},
		{"payout_rk_test", "rk_test_123456", "sk_test_123456", true},
		{"payout_rk_live", "rk_live_123456", "sk_test_123456", true},
		{"rs_prefix_key", "rs_test_123456", "sk_test_123456", true},
		{"rs_prefix_secret", "pk_test_123456", "rs_test_123456", true},
		{"whsec_as_key", "whsec_123456", "sk_test_123456", true},
		{"whsec_as_secret", "pk_test_123456", "whsec_123456", true},
		{"swapped", "sk_test_123456", "pk_test_123456", true},
		{"bare_pk_prefix", "pk_test_", "sk_test_123456", true},
		{"bare_sk_prefix", "pk_test_123456", "sk_test_", true},
		{"colon_in_key", "pk_test_a:b", "sk_test_123456", false},
		{"leading_space", " pk_test_123", "sk_test_123456", false},
		{"empty_key", "", "sk_test_123456", false},
		{"empty_secret", "pk_test_123456", "", false},
	}

	for _, tc := range badPairs {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSandboxCredentials(tc.key, tc.secret)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if tc.secErr && !errors.Is(err, ErrSecurity) {
				t.Fatalf("expected ErrSecurity for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestValidateProductionBaseURL(t *testing.T) {
	for _, okURL := range []string{"https://api.paymos.io", "https://api.paymos.io/", "https://API.PAYMOS.IO"} {
		got, err := ValidateProductionBaseURL(okURL)
		if err != nil || got != "https://api.paymos.io" {
			t.Fatalf("ValidateProductionBaseURL(%q) = %q, %v", okURL, got, err)
		}
	}

	badURLs := []string{
		"",
		"http://api.paymos.io",
		"https://api.paymos.io/v1",
		"https://api.paymos.io:8443",
		"https://evil.example",
		"https://127.0.0.1",
		"http://127.0.0.1:8080",
		"http://169.254.169.254",
		"https://user:pass@api.paymos.io",
		"https://api.paymos.io?foo=bar",
		"https://api.paymos.io#frag",
		" https://api.paymos.io",
		"https://api.paymos.io\n",
	}
	for _, u := range badURLs {
		if _, err := ValidateProductionBaseURL(u); err == nil {
			t.Errorf("expected ValidateProductionBaseURL to reject %q", u)
		}
	}
}

func TestValidateAmountForCurrencyISO4217(t *testing.T) {
	valid := []struct {
		amount   string
		currency string
	}{
		{"10.00", "USD"},
		{"0.01", "USD"},
		{"99", "EUR"},
		{"23.5", "GBP"},
		{"1000", "JPY"},
		{"50000", "KRW"},
		{"250000", "VND"},
		{"1500", "CLP"},
		{"10.500", "KWD"},
		{"1.234", "BHD"},
		{"10.25", "USDT"},
		{"0.000001", "XAUT"},
		{"1.123456", "XAUT"},
		{"50.00", "USDC"},
		{"25", "USD1"},
		{"12.5", "DAI"},
	}
	for _, tc := range valid {
		if err := ValidateAmountForCurrency(tc.amount, tc.currency); err != nil {
			t.Errorf("expected %s %s to be valid, got %v", tc.amount, tc.currency, err)
		}
	}

	invalid := []struct {
		amount   string
		currency string
	}{
		{"10.005", "USD"},
		{"10.5", "JPY"},
		{"10.00", "JPY"},
		{"10.0", "KRW"},
		{"10.1", "VND"},
		{"10.50", "CLP"},
		{"1.2345", "KWD"},
		{"1.2345", "BHD"},
		{"10.001", "USDT"},
		{"10.005", "USDC"},
		{"10.123", "USD1"},
		{"10.123", "DAI"},
		{"0.1234567", "XAUT"},
		{"0", "USD"},
		{"0.00", "USD"},
		{"0.000", "KWD"},
		{"-10.00", "USD"},
		{"+10.00", "USD"},
		{"010.00", "USD"},
		{"10.", "USD"},
		{".50", "USD"},
		{"1e2", "USD"},
		{"10.00", "BTC"},
		{"10.00", "ETH"},
	}
	for _, tc := range invalid {
		if err := ValidateAmountForCurrency(tc.amount, tc.currency); err == nil {
			t.Errorf("expected %s %s to be rejected", tc.amount, tc.currency)
		}
	}
}

func TestLoadConfigModesAndMatrix(t *testing.T) {
	// Verify all 45 supported ISO 4217 fiat currencies pass ValidateCurrency.
	if len(fiatCurrencyMinorUnits) != 45 {
		t.Fatalf("expected 45 ISO 4217 fiat currencies, got %d", len(fiatCurrencyMinorUnits))
	}
	for code := range fiatCurrencyMinorUnits {
		if err := ValidateCurrency(code); err != nil {
			t.Errorf("fiat currency %s failed: %v", code, err)
		}
	}

	// Verify token-network validation catches invalid pairs and "tron" typo.
	envFrom := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}

	_, err := LoadConfig(envFrom(map[string]string{
		"mode":            "sandbox-smoke",
		"api_key_id":      "pk_test_abc",
		"api_secret":      "sk_test_xyz",
		"project_id":      "prj_123",
		"amount":          "10.00",
		"currency":        "USD",
		"payment_token":   "USDT",
		"payment_network": "tron",
	}), NewRedactor())
	if err == nil {
		t.Fatal("expected 'tron' payment_network to be rejected in favor of TRC20")
	}

	_, err = LoadConfig(envFrom(map[string]string{
		"mode":            "sandbox-smoke",
		"api_key_id":      "pk_test_abc",
		"api_secret":      "sk_test_xyz",
		"project_id":      "prj_123",
		"amount":          "10.00",
		"currency":        "USD",
		"payment_token":   "USDT",
		"payment_network": "BASE",
	}), NewRedactor())
	if err == nil {
		t.Fatal("expected unsupported USDT on BASE pair to be rejected")
	}

	// M3: Fiat currency with empty payment_token defaults to USDT, so BASE/SUI must fail fast.
	for _, badNet := range []string{"BASE", "SUI"} {
		_, err = LoadConfig(envFrom(map[string]string{
			"mode":            "sandbox-smoke",
			"api_key_id":      "pk_test_abc",
			"api_secret":      "sk_test_xyz",
			"project_id":      "prj_123",
			"amount":          "10.00",
			"currency":        "USD",
			"payment_network": badNet,
		}), NewRedactor())
		if !errors.Is(err, ErrConfig) {
			t.Fatalf("expected fiat USD + default USDT + %s to fail fast with ErrConfig, got %v", badNet, err)
		}
	}

	// Explicit payment_token=USDC + payment_network=BASE with fiat USD succeeds.
	if _, err = LoadConfig(envFrom(map[string]string{
		"mode":            "sandbox-smoke",
		"api_key_id":      "pk_test_abc",
		"api_secret":      "sk_test_xyz",
		"project_id":      "prj_123",
		"amount":          "10.00",
		"currency":        "USD",
		"payment_token":   "USDC",
		"payment_network": "BASE",
	}), NewRedactor()); err != nil {
		t.Fatalf("expected USD + USDC on BASE to succeed, got %v", err)
	}

	// Mutually exclusive webhook_payload vs webhook_payload_file.
	_, err = LoadConfig(envFrom(map[string]string{
		"mode":                 "verify-webhook",
		"webhook_secret":       "whsec_abc",
		"webhook_signature":    "t=1700000000,v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"webhook_payload":      "{}",
		"webhook_payload_file": "event.json",
	}), NewRedactor())
	if err == nil {
		t.Fatal("expected mutually exclusive payload inputs to be rejected")
	}
}
