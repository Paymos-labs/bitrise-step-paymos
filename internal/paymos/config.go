package paymos

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const (
	DefaultAPIBaseURL     = "https://api.paymos.io"
	DefaultMode           = "check-time"
	DefaultAmount         = "10.00"
	DefaultCurrency       = "USD"
	DefaultMaxClockSkew   = int64(120)
	MaxAllowedClockSkew   = int64(3600)
	DefaultTimeoutSeconds = 15
	MinTimeoutSeconds     = 1
	MaxTimeoutSeconds     = 120
	PluginVersion         = "1.0.0"
	PluginUserAgent       = "paymos-bitrise-step/" + PluginVersion
	ModeCheckTime         = "check-time"
	ModeVerifyWebhook     = "verify-webhook"
	ModeSandboxSmoke      = "sandbox-smoke"
)

var (
	// ErrConfig marks a configuration/input validation failure (exit code 2).
	ErrConfig = errors.New("configuration error")
	// ErrSecurity marks a security invariant violation (live keys in sandbox, SSRF, redirect, etc.).
	ErrSecurity = errors.New("security violation")

	// Exact Paymos invoice decimal precision for the 5 accepted crypto assets
	// (4 stablecoins: USDT/USDC/USD1/DAI + 1 gold-backed token: XAUT), matching
	// Paymos CreateInvoiceCommand / FeeCalculator.TryInvoicePrecision.
	cryptoAssetInvoiceDecimals = map[string]int{
		"USDT": 2,
		"USDC": 2,
		"USD1": 2,
		"DAI":  2,
		"XAUT": 6,
	}

	// Exact 45 ISO-4217 fiat currencies supported by Paymos with their minor-unit precision.
	fiatCurrencyMinorUnits = map[string]int{
		// 0-decimal currencies
		"JPY": 0, "KRW": 0, "VND": 0, "CLP": 0,
		// 3-decimal currencies
		"BHD": 3, "KWD": 3,
		// 2-decimal currencies
		"USD": 2, "EUR": 2, "GBP": 2, "CHF": 2, "CAD": 2, "AUD": 2, "NZD": 2,
		"PLN": 2, "CZK": 2, "DKK": 2, "SEK": 2, "NOK": 2, "HUF": 2, "RUB": 2,
		"UAH": 2, "GEL": 2, "CNY": 2, "HKD": 2, "INR": 2, "IDR": 2, "MYR": 2,
		"PHP": 2, "THB": 2, "PKR": 2, "SGD": 2, "BRL": 2, "MXN": 2, "ARS": 2,
		"TRY": 2, "AED": 2, "ILS": 2, "NGN": 2, "ZAR": 2, "BDT": 2, "BMD": 2,
		"LKR": 2, "MMK": 2, "SAR": 2, "TWD": 2,
	}

	// Exact Paymos mainnet deposit networks (13 networks; Tron is TRC20).
	depositNetworks = map[string]struct{}{
		"TRC20":    {},
		"ERC20":    {},
		"BEP20":    {},
		"POLYGON":  {},
		"ARBITRUM": {},
		"OPTIMISM": {},
		"BASE":     {},
		"TON":      {},
		"AVAX":     {},
		"SOL":      {},
		"NEAR":     {},
		"SUI":      {},
		"PLASMA":   {},
	}

	// Exact Paymos token-network deposit matrix (docs/supported-currencies.md).
	tokenDepositNetworks = map[string]map[string]struct{}{
		"USDT": {
			"TRC20": {}, "ERC20": {}, "BEP20": {}, "POLYGON": {}, "ARBITRUM": {},
			"OPTIMISM": {}, "TON": {}, "AVAX": {}, "SOL": {}, "NEAR": {}, "PLASMA": {},
		},
		"USDC": {
			"ERC20": {}, "BEP20": {}, "POLYGON": {}, "ARBITRUM": {}, "OPTIMISM": {},
			"BASE": {}, "AVAX": {}, "SOL": {}, "NEAR": {}, "SUI": {},
		},
		"XAUT": {"ERC20": {}},
		"DAI":  {"ERC20": {}},
		"USD1": {"ERC20": {}, "SOL": {}},
	}

	// Valid Paymos sandbox invoice simulation stages (docs/invoices/simulate-payment.md).
	simulateOutcomes = map[string][]string{
		"paid":      {"paid"},
		"overpaid":  {"paid_over"},
		"underpay":  {"underpaid_waiting", "underpaid"},
		"cancel":    {"cancelled"},
		"paid_late": {"expired", "underpaid"},
	}
)

// Config holds the validated Bitrise Step configuration loaded strictly from environment variables.
type Config struct {
	Mode                   string
	APIKeyID               string
	APISecret              string
	ProjectID              string
	Amount                 string
	Currency               string
	SimulateOutcome        string
	PaymentToken           string
	PaymentNetwork         string
	WebhookSecrets         [][]byte
	WebhookSignature       string
	WebhookPayload         string
	WebhookPayloadFile     string
	MaxClockSkewSeconds    int64
	ReplayToleranceSeconds int64
	TimeoutSeconds         int
	APIBaseURL             string
	BuildNumber            string
	BuildSlug              string
}

// LoadConfig reads and validates Bitrise Step inputs from lookupEnv (defaulting to os.LookupEnv).
// Sensitive inputs are registered into redactor immediately before any validation runs so even
// configuration errors never leak credential material.
func LoadConfig(lookupEnv func(string) (string, bool), redactor *Redactor) (Config, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	get := func(key string) string {
		v, _ := lookupEnv(key)
		return v
	}

	rawAPIKey := get("api_key_id")
	rawAPISecret := get("api_secret")
	rawWebhookSecret := get("webhook_secret")
	rawWebhookSig := get("webhook_signature")

	// Register all secret inputs immediately so every subsequent error is scrubbed.
	if redactor != nil {
		redactor.Add(rawAPIKey, rawAPISecret, rawWebhookSecret, rawWebhookSig)
		for _, part := range strings.Split(rawWebhookSecret, ",") {
			redactor.Add(strings.TrimSpace(part))
		}
	}

	mode := strings.TrimSpace(get("mode"))
	if mode == "" {
		mode = DefaultMode
	}
	switch mode {
	case ModeCheckTime, ModeVerifyWebhook, ModeSandboxSmoke:
	default:
		return Config{}, fmt.Errorf("%w: unsupported mode %q (allowed: check-time, verify-webhook, sandbox-smoke)", ErrConfig, mode)
	}

	timeoutSeconds, err := parseIntRange(get("timeout_seconds"), DefaultTimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds, "timeout_seconds")
	if err != nil {
		return Config{}, err
	}

	rawBaseURL := get("api_base_url")
	if strings.TrimSpace(rawBaseURL) == "" {
		rawBaseURL = DefaultAPIBaseURL
	}
	baseURL, err := ValidateProductionBaseURL(rawBaseURL)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		Mode:           mode,
		TimeoutSeconds: timeoutSeconds,
		APIBaseURL:     baseURL,
		BuildNumber:    get("BITRISE_BUILD_NUMBER"),
		BuildSlug:      get("BITRISE_BUILD_SLUG"),
	}

	switch mode {
	case ModeCheckTime:
		maxSkew, err := parseInt64Range(get("max_clock_skew_seconds"), DefaultMaxClockSkew, 0, MaxAllowedClockSkew, "max_clock_skew_seconds")
		if err != nil {
			return Config{}, err
		}
		cfg.MaxClockSkewSeconds = maxSkew

	case ModeVerifyWebhook:
		secrets, err := ParseWebhookSecrets(rawWebhookSecret)
		if err != nil {
			return Config{}, fmt.Errorf("%w: %v", ErrConfig, err)
		}
		if strings.TrimSpace(rawWebhookSig) == "" {
			return Config{}, fmt.Errorf("%w: webhook_signature is required in verify-webhook mode", ErrConfig)
		}
		payloadInline := get("webhook_payload")
		payloadFile := strings.TrimSpace(get("webhook_payload_file"))
		if payloadInline != "" && payloadFile != "" {
			return Config{}, fmt.Errorf("%w: specify either webhook_payload or webhook_payload_file, not both", ErrConfig)
		}
		if payloadInline == "" && payloadFile == "" {
			return Config{}, fmt.Errorf("%w: verify-webhook requires either webhook_payload or webhook_payload_file", ErrConfig)
		}
		tol, err := parseInt64Range(get("replay_tolerance_seconds"), DefaultReplayTolerance, 0, MaxReplayTolerance, "replay_tolerance_seconds")
		if err != nil {
			return Config{}, err
		}
		cfg.WebhookSecrets = secrets
		cfg.WebhookSignature = rawWebhookSig
		cfg.WebhookPayload = payloadInline
		cfg.WebhookPayloadFile = payloadFile
		cfg.ReplayToleranceSeconds = tol

	case ModeSandboxSmoke:
		if err := ValidateSandboxCredentials(rawAPIKey, rawAPISecret); err != nil {
			return Config{}, err
		}
		projectID := strings.TrimSpace(get("project_id"))
		if err := ValidateProjectID(projectID); err != nil {
			return Config{}, err
		}
		currency := strings.ToUpper(strings.TrimSpace(get("currency")))
		if currency == "" {
			currency = DefaultCurrency
		}
		if err := ValidateCurrency(currency); err != nil {
			return Config{}, err
		}
		amount := strings.TrimSpace(get("amount"))
		if amount == "" {
			amount = DefaultAmount
		}
		if err := ValidateAmountForCurrency(amount, currency); err != nil {
			return Config{}, err
		}
		simOutcome, err := ValidateSimulateOutcome(get("simulate_outcome"))
		if err != nil {
			return Config{}, err
		}
		paymentToken, err := ValidateOptionalPaymentToken(get("payment_token"))
		if err != nil {
			return Config{}, err
		}
		paymentNetwork, err := ValidateOptionalPaymentNetwork(get("payment_network"))
		if err != nil {
			return Config{}, err
		}
		if paymentToken != "" && paymentNetwork != "" {
			if !IsSupportedTokenNetwork(paymentToken, paymentNetwork) {
				return Config{}, fmt.Errorf("%w: unsupported Paymos deposit pair %s on %s", ErrConfig, paymentToken, paymentNetwork)
			}
		}
		if IsAcceptedCryptoAsset(currency) {
			if paymentToken != "" && paymentToken != currency {
				return Config{}, fmt.Errorf("%w: payment_token (%s) must match crypto invoice currency (%s)", ErrConfig, paymentToken, currency)
			}
			if paymentNetwork != "" && paymentToken == "" && !IsSupportedTokenNetwork(currency, paymentNetwork) {
				return Config{}, fmt.Errorf("%w: unsupported Paymos deposit pair %s on %s", ErrConfig, currency, paymentNetwork)
			}
		} else if paymentToken == "" && paymentNetwork != "" {
			// Fiat invoice defaults payment_token to USDT during confirm-payment; fail fast if
			// the requested payment_network does not support USDT (for example BASE or SUI).
			if !IsSupportedTokenNetwork("USDT", paymentNetwork) {
				return Config{}, fmt.Errorf("%w: unsupported Paymos deposit pair USDT on %s (set payment_token explicitly for networks not supporting USDT)", ErrConfig, paymentNetwork)
			}
		}

		cfg.APIKeyID = rawAPIKey
		cfg.APISecret = rawAPISecret
		cfg.ProjectID = projectID
		cfg.Amount = amount
		cfg.Currency = currency
		cfg.SimulateOutcome = simOutcome
		cfg.PaymentToken = paymentToken
		cfg.PaymentNetwork = paymentNetwork
	}

	return cfg, nil
}

// ValidateProductionBaseURL enforces exact origin https://api.paymos.io in production configuration.
func ValidateProductionBaseURL(raw string) (string, error) {
	if raw == "" || len(raw) > 2048 {
		return "", fmt.Errorf("%w: api_base_url must be https://api.paymos.io", ErrConfig)
	}
	if strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("%w: api_base_url must not contain leading or trailing whitespace", ErrConfig)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f {
			return "", fmt.Errorf("%w: api_base_url contains invalid whitespace, control, or non-ASCII characters", ErrConfig)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: api_base_url is not a valid URL", ErrConfig)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: api_base_url must not embed userinfo credentials", ErrSecurity)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: api_base_url must not include query parameters or fragments", ErrConfig)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("%w: api_base_url must not include a path prefix (use https://api.paymos.io)", ErrConfig)
	}
	if strings.ToLower(u.Scheme) != "https" {
		return "", fmt.Errorf("%w: api_base_url must use https:// (got %q)", ErrSecurity, u.Scheme)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := u.Port()
	if host != "api.paymos.io" || (port != "" && port != "443") {
		return "", fmt.Errorf("%w: api_base_url must point strictly to canonical origin https://api.paymos.io", ErrSecurity)
	}
	return DefaultAPIBaseURL, nil
}

// ValidateSandboxCredentials strictly enforces Paymos Sandbox Payment credentials
// (`pk_test_*` + `sk_test_*`) and immediately refuses live keys, payout keys, `rs_*`, and `whsec_*`.
func ValidateSandboxCredentials(apiKeyID, apiSecret string) error {
	if apiKeyID == "" {
		return fmt.Errorf("%w: api_key_id is required in sandbox-smoke mode", ErrConfig)
	}
	if apiSecret == "" {
		return fmt.Errorf("%w: api_secret is required in sandbox-smoke mode", ErrConfig)
	}
	if strings.TrimSpace(apiKeyID) != apiKeyID {
		return fmt.Errorf("%w: api_key_id must not contain leading or trailing whitespace", ErrConfig)
	}
	if strings.TrimSpace(apiSecret) != apiSecret {
		return fmt.Errorf("%w: api_secret must not contain leading or trailing whitespace", ErrConfig)
	}
	for i := 0; i < len(apiKeyID); i++ {
		if apiKeyID[i] <= 0x20 || apiKeyID[i] >= 0x7f || apiKeyID[i] == ':' {
			return fmt.Errorf("%w: api_key_id must contain only printable ASCII characters without spaces or ':'", ErrConfig)
		}
	}
	for i := 0; i < len(apiSecret); i++ {
		if apiSecret[i] <= 0x20 || apiSecret[i] >= 0x7f {
			return fmt.Errorf("%w: api_secret must contain only printable ASCII characters without spaces", ErrConfig)
		}
	}

	keyLower := strings.ToLower(apiKeyID)
	secLower := strings.ToLower(apiSecret)

	// Explicitly refuse production, payout, rs_, and webhook credentials before any network I/O.
	switch {
	case strings.HasPrefix(keyLower, "pk_live_"):
		return fmt.Errorf("%w: live production key (pk_live_*) is strictly refused in sandbox-smoke mode; provide a Sandbox Payment key (pk_test_*)", ErrSecurity)
	case strings.HasPrefix(keyLower, "rk_"):
		return fmt.Errorf("%w: payout key (rk_*) is strictly refused in sandbox-smoke mode; provide a Sandbox Payment key (pk_test_*)", ErrSecurity)
	case strings.HasPrefix(keyLower, "rs_"):
		return fmt.Errorf("%w: rs_* credential is strictly refused in sandbox-smoke mode; provide a Sandbox Payment key (pk_test_*)", ErrSecurity)
	case strings.HasPrefix(keyLower, "sk_"):
		return fmt.Errorf("%w: API secret (sk_*) was passed in api_key_id; provide a Sandbox Payment key (pk_test_*)", ErrSecurity)
	case strings.HasPrefix(keyLower, "whsec_"):
		return fmt.Errorf("%w: webhook secret (whsec_*) is strictly refused in api_key_id; provide a Sandbox Payment key (pk_test_*)", ErrSecurity)
	}
	if !strings.HasPrefix(apiKeyID, "pk_test_") || len(apiKeyID) <= len("pk_test_") {
		return fmt.Errorf("%w: sandbox-smoke requires a valid Sandbox Payment key starting with 'pk_test_'", ErrSecurity)
	}

	switch {
	case strings.HasPrefix(secLower, "sk_live_"):
		return fmt.Errorf("%w: live production secret (sk_live_*) is strictly refused in sandbox-smoke mode; provide a Sandbox secret (sk_test_*)", ErrSecurity)
	case strings.HasPrefix(secLower, "pk_"):
		return fmt.Errorf("%w: API key ID (pk_*) was passed in api_secret; provide a Sandbox secret (sk_test_*)", ErrSecurity)
	case strings.HasPrefix(secLower, "rk_"):
		return fmt.Errorf("%w: payout key (rk_*) is strictly refused in api_secret; provide a Sandbox secret (sk_test_*)", ErrSecurity)
	case strings.HasPrefix(secLower, "rs_"):
		return fmt.Errorf("%w: rs_* credential is strictly refused in api_secret; provide a Sandbox secret (sk_test_*)", ErrSecurity)
	case strings.HasPrefix(secLower, "whsec_"):
		return fmt.Errorf("%w: webhook secret (whsec_*) is strictly refused in api_secret; provide a Sandbox secret (sk_test_*)", ErrSecurity)
	}
	if !strings.HasPrefix(apiSecret, "sk_test_") || len(apiSecret) <= len("sk_test_") {
		return fmt.Errorf("%w: sandbox-smoke requires a valid Sandbox API secret starting with 'sk_test_'", ErrSecurity)
	}

	return nil
}

// ValidateProjectID verifies a Paymos prefixed project identifier (prj_*).
func ValidateProjectID(projectID string) error {
	if !strings.HasPrefix(projectID, "prj_") {
		return fmt.Errorf("%w: project_id must start with 'prj_'", ErrConfig)
	}
	suffix := projectID[len("prj_"):]
	if len(suffix) < 1 || len(suffix) > 64 {
		return fmt.Errorf("%w: project_id must have 1 to 64 identifier characters after 'prj_'", ErrConfig)
	}
	for i := 0; i < len(suffix); i++ {
		b := suffix[i]
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			return fmt.Errorf("%w: project_id contains invalid characters", ErrConfig)
		}
	}
	return nil
}

// ValidateInvoiceID verifies a Paymos prefixed invoice identifier (inv_*).
func ValidateInvoiceID(invoiceID string) bool {
	if !strings.HasPrefix(invoiceID, "inv_") {
		return false
	}
	suffix := invoiceID[len("inv_"):]
	if len(suffix) < 1 || len(suffix) > 64 {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		b := suffix[i]
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			return false
		}
	}
	return true
}

// IsAcceptedCryptoAsset reports whether code is one of Paymos's 5 accepted crypto assets.
func IsAcceptedCryptoAsset(code string) bool {
	_, ok := cryptoAssetInvoiceDecimals[strings.ToUpper(code)]
	return ok
}

// IsSupportedTokenNetwork reports whether (token, network) is in Paymos's deposit matrix.
func IsSupportedTokenNetwork(token, network string) bool {
	nets, ok := tokenDepositNetworks[strings.ToUpper(token)]
	if !ok {
		return false
	}
	_, ok = nets[strings.ToUpper(network)]
	return ok
}

// ValidateCurrency checks whether currency is one of the 45 ISO-4217 fiat codes or 5 crypto assets.
func ValidateCurrency(currency string) error {
	upper := strings.ToUpper(strings.TrimSpace(currency))
	if upper == "" {
		return fmt.Errorf("%w: currency must not be empty", ErrConfig)
	}
	if _, ok := fiatCurrencyMinorUnits[upper]; ok {
		return nil
	}
	if _, ok := cryptoAssetInvoiceDecimals[upper]; ok {
		return nil
	}
	return fmt.Errorf("%w: unsupported currency %q (must be one of the 45 supported ISO 4217 fiat codes or USDT, USDC, USD1, DAI, XAUT)", ErrConfig, currency)
}

// ValidateAmountForCurrency validates that amount is a positive canonical decimal string
// conforming to Paymos's exact currency precision rules:
//   - Fiat ISO 4217 minor units: 0 decimals for JPY/KRW/VND/CLP, 3 for BHD/KWD, 2 for all other 39 fiat currencies
//   - Crypto invoice precision: 2 decimals for USDT/USDC/USD1/DAI, 6 decimals for XAUT
func ValidateAmountForCurrency(amount, currency string) error {
	if amount == "" {
		return fmt.Errorf("%w: amount must not be empty", ErrConfig)
	}
	upperCurrency := strings.ToUpper(strings.TrimSpace(currency))
	var maxDecimals int
	isFiat := false
	if minor, ok := fiatCurrencyMinorUnits[upperCurrency]; ok {
		maxDecimals = minor
		isFiat = true
	} else if cryptoDec, ok := cryptoAssetInvoiceDecimals[upperCurrency]; ok {
		maxDecimals = cryptoDec
	} else {
		return fmt.Errorf("%w: unsupported currency %q", ErrConfig, currency)
	}

	dotIdx := strings.IndexByte(amount, '.')
	var intPart, fracPart string
	if dotIdx < 0 {
		intPart = amount
	} else {
		if strings.IndexByte(amount[dotIdx+1:], '.') >= 0 {
			return fmt.Errorf("%w: amount %q is not a valid positive decimal string", ErrConfig, amount)
		}
		intPart = amount[:dotIdx]
		fracPart = amount[dotIdx+1:]
		if len(fracPart) == 0 {
			return fmt.Errorf("%w: amount %q must not end with a trailing decimal point", ErrConfig, amount)
		}
	}

	if len(intPart) == 0 || len(intPart) > 15 {
		return fmt.Errorf("%w: amount %q has an invalid integer component", ErrConfig, amount)
	}
	if len(intPart) > 1 && intPart[0] == '0' {
		return fmt.Errorf("%w: amount %q must not contain leading zeros", ErrConfig, amount)
	}
	for i := 0; i < len(intPart); i++ {
		if intPart[i] < '0' || intPart[i] > '9' {
			return fmt.Errorf("%w: amount %q must contain only ASCII digits and an optional decimal point", ErrConfig, amount)
		}
	}
	for i := 0; i < len(fracPart); i++ {
		if fracPart[i] < '0' || fracPart[i] > '9' {
			return fmt.Errorf("%w: amount %q must contain only ASCII digits in its fractional part", ErrConfig, amount)
		}
	}

	if len(fracPart) > maxDecimals {
		if isFiat && maxDecimals == 0 {
			return fmt.Errorf("%w: currency %s uses 0 decimal places; amount %q must be a whole number", ErrConfig, upperCurrency, amount)
		}
		return fmt.Errorf("%w: currency %s allows at most %d decimal places; amount %q exceeds precision", ErrConfig, upperCurrency, maxDecimals, amount)
	}

	// Ensure strictly greater than zero (reject "0", "0.0", "0.00", "0.000", etc.).
	hasNonZero := false
	for i := 0; i < len(intPart); i++ {
		if intPart[i] != '0' {
			hasNonZero = true
			break
		}
	}
	if !hasNonZero {
		for i := 0; i < len(fracPart); i++ {
			if fracPart[i] != '0' {
				hasNonZero = true
				break
			}
		}
	}
	if !hasNonZero {
		return fmt.Errorf("%w: amount must be strictly greater than zero", ErrConfig)
	}

	return nil
}

// ValidateSimulateOutcome validates optional sandbox simulation outcome.
func ValidateSimulateOutcome(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" || norm == "none" {
		return "", nil
	}
	if _, ok := simulateOutcomes[norm]; !ok {
		return "", fmt.Errorf("%w: unsupported simulate_outcome %q (allowed: none, paid, overpaid, underpay, cancel, paid_late)", ErrConfig, raw)
	}
	return norm, nil
}

// ValidateOptionalPaymentToken validates an optional crypto settlement token.
func ValidateOptionalPaymentToken(raw string) (string, error) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "" {
		return "", nil
	}
	if _, ok := cryptoAssetInvoiceDecimals[upper]; !ok {
		return "", fmt.Errorf("%w: unsupported payment_token %q (allowed: USDT, USDC, USD1, DAI, XAUT)", ErrConfig, raw)
	}
	return upper, nil
}

// ValidateOptionalPaymentNetwork validates an optional Paymos mainnet deposit network code.
func ValidateOptionalPaymentNetwork(raw string) (string, error) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "" {
		return "", nil
	}
	if upper == "TRON" {
		return "", fmt.Errorf("%w: unsupported payment_network %q; Paymos uses canonical network code 'TRC20'", ErrConfig, raw)
	}
	if _, ok := depositNetworks[upper]; !ok {
		return "", fmt.Errorf("%w: unsupported payment_network %q", ErrConfig, raw)
	}
	return upper, nil
}

func parseIntRange(raw string, def, minVal, maxVal int, name string) (int, error) {
	v, err := parseInt64Range(raw, int64(def), int64(minVal), int64(maxVal), name)
	if err != nil {
		return 0, err
	}
	return int(v), nil
}

func parseInt64Range(raw string, def, minVal, maxVal int64, name string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || v < minVal || v > maxVal {
		return 0, fmt.Errorf("%w: %s must be an integer between %d and %d", ErrConfig, name, minVal, maxVal)
	}
	return v, nil
}
