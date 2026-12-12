package paymos

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// Runtime bundles injectable dependencies for running the Bitrise Step.
type Runtime struct {
	LookupEnv  func(string) (string, bool)
	Clock      func() time.Time
	Exporter   EnvExporter
	ClientOpts []ClientOption
	Stdout     io.Writer
	Stderr     io.Writer
}

// RunResult summarizes a completed Step run for logging and programmatic testing.
type RunResult struct {
	ExitCode int
	Mode     string
	Outputs  map[string]string
	Err      error
}

// Execute loads configuration, runs the selected Paymos Bitrise Step mode, exports Step
// outputs via envman, and scrubs all logs and errors against secret disclosure.
func Execute(ctx context.Context, rt Runtime) RunResult {
	if rt.LookupEnv == nil {
		rt.LookupEnv = os.LookupEnv
	}
	if rt.Clock == nil {
		rt.Clock = time.Now
	}
	if rt.Stdout == nil {
		rt.Stdout = os.Stdout
	}
	if rt.Stderr == nil {
		rt.Stderr = os.Stderr
	}

	redactor := NewRedactor()
	if rt.Exporter == nil {
		rt.Exporter = NewEnvmanExporter(redactor)
	}

	cfg, err := LoadConfig(rt.LookupEnv, redactor)
	if err != nil {
		safeErr := redactor.ScrubError(err)
		_, _ = fmt.Fprintf(rt.Stderr, "Error: %s\n", safeErr.Error())
		return RunResult{
			ExitCode: exitCodeForError(err),
			Err:      safeErr,
		}
	}

	outputs := make(map[string]string)
	var runErr error

	switch cfg.Mode {
	case ModeCheckTime:
		runErr = runCheckTime(ctx, cfg, rt, redactor, outputs)
	case ModeVerifyWebhook:
		runErr = runVerifyWebhook(ctx, cfg, rt, redactor, outputs)
	case ModeSandboxSmoke:
		runErr = runSandboxSmoke(ctx, cfg, rt, redactor, outputs)
	default:
		runErr = fmt.Errorf("%w: unsupported mode %q", ErrConfig, cfg.Mode)
	}

	if runErr != nil {
		safeErr := redactor.ScrubError(runErr)
		_, _ = fmt.Fprintf(rt.Stderr, "Error [%s]: %s\n", cfg.Mode, safeErr.Error())
		return RunResult{
			ExitCode: exitCodeForError(runErr),
			Mode:     cfg.Mode,
			Outputs:  outputs,
			Err:      safeErr,
		}
	}

	return RunResult{
		ExitCode: 0,
		Mode:     cfg.Mode,
		Outputs:  outputs,
	}
}

func runCheckTime(ctx context.Context, cfg Config, rt Runtime, redactor *Redactor, outputs map[string]string) error {
	opts := append([]ClientOption{
		WithTimeout(time.Duration(cfg.TimeoutSeconds) * time.Second),
		WithClock(rt.Clock),
		WithRedactor(redactor),
		WithCorrelationID(cfg.BuildSlug),
	}, rt.ClientOpts...)

	client, err := NewClient(opts...)
	if err != nil {
		return err
	}

	before := rt.Clock().Unix()
	resp, err := client.GetTime(ctx)
	if err != nil {
		return err
	}
	after := rt.Clock().Unix()

	localMid := before + (after-before)/2
	skew, ok := absUnixDiff(localMid, resp.ServerTime)
	if !ok {
		return errors.New("unable to compute clock skew from server_time")
	}

	serverTimeStr := strconv.FormatInt(resp.ServerTime, 10)
	skewStr := strconv.FormatInt(skew, 10)

	if err := exportOutput(ctx, rt.Exporter, outputs, "PAYMOS_SERVER_TIME", serverTimeStr); err != nil {
		return err
	}
	if err := exportOutput(ctx, rt.Exporter, outputs, "PAYMOS_CLOCK_SKEW_SECONDS", skewStr); err != nil {
		return err
	}

	if skew > cfg.MaxClockSkewSeconds {
		return fmt.Errorf(
			"runner clock skew (%ds) exceeds max_clock_skew_seconds (%ds); server_time=%d, local_time=%d",
			skew, cfg.MaxClockSkewSeconds, resp.ServerTime, localMid,
		)
	}

	_, _ = fmt.Fprintf(
		rt.Stdout,
		"%s\n",
		redactor.Scrub(fmt.Sprintf(
			"Paymos check-time passed: server_time=%s skew=%ss (max=%ds)",
			serverTimeStr, skewStr, cfg.MaxClockSkewSeconds,
		)),
	)
	return nil
}

func runVerifyWebhook(ctx context.Context, cfg Config, rt Runtime, redactor *Redactor, outputs map[string]string) error {
	var rawBody []byte
	var err error
	if cfg.WebhookPayloadFile != "" {
		rawBody, err = ReadWebhookPayloadFile(cfg.WebhookPayloadFile, MaxWebhookBodyBytes)
		if err != nil {
			return err
		}
	} else {
		rawBody = []byte(cfg.WebhookPayload)
	}

	res, err := VerifyWebhook(WebhookVerificationOptions{
		RawBody:          rawBody,
		SignatureHeader:  cfg.WebhookSignature,
		Secrets:          cfg.WebhookSecrets,
		ToleranceSeconds: cfg.ReplayToleranceSeconds,
		Now:              rt.Clock(),
	})
	if err != nil {
		return err
	}

	if err := exportOutput(ctx, rt.Exporter, outputs, "PAYMOS_WEBHOOK_EVENT_ID", res.EventID); err != nil {
		return err
	}
	if err := exportOutput(ctx, rt.Exporter, outputs, "PAYMOS_WEBHOOK_EVENT_TYPE", res.EventType); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(
		rt.Stdout,
		"%s\n",
		redactor.Scrub(fmt.Sprintf(
			"Paymos verify-webhook passed: event_id=%s event_type=%s version=%d skew=%ds bytes=%d",
			res.EventID, res.EventType, res.Version, res.SkewSeconds, res.BodyBytes,
		)),
	)
	return nil
}

func runSandboxSmoke(ctx context.Context, cfg Config, rt Runtime, redactor *Redactor, outputs map[string]string) error {
	// Defense-in-depth: re-verify strict Sandbox credentials right before creating the client.
	if err := ValidateSandboxCredentials(cfg.APIKeyID, cfg.APISecret); err != nil {
		return err
	}

	opts := append([]ClientOption{
		WithCredentials(cfg.APIKeyID, cfg.APISecret),
		WithTimeout(time.Duration(cfg.TimeoutSeconds) * time.Second),
		WithClock(rt.Clock),
		WithRedactor(redactor),
		WithCorrelationID(cfg.BuildSlug),
	}, rt.ClientOpts...)

	client, err := NewClient(opts...)
	if err != nil {
		return err
	}

	orderID := generateSmokeOrderID(cfg.BuildNumber, rt.Clock().Unix())
	createReq := CreateInvoiceRequest{
		ProjectID:       cfg.ProjectID,
		Amount:          cfg.Amount,
		Currency:        cfg.Currency,
		ExternalOrderID: orderID,
	}
	// On POST /v1/invoices, network is only valid for crypto-priced invoices.
	if IsAcceptedCryptoAsset(cfg.Currency) && cfg.PaymentNetwork != "" {
		createReq.Network = cfg.PaymentNetwork
	}

	created, err := client.CreateInvoice(ctx, createReq)
	if err != nil {
		return err
	}
	if !created.IsTest {
		return fmt.Errorf("%w: POST /v1/invoices response did not report is_test=true (sandbox invariant violated)", ErrSecurity)
	}
	if !ValidateInvoiceID(created.InvoiceID) {
		return errors.New("POST /v1/invoices did not return a valid 'inv_*' invoice_id")
	}

	current := created
	if cfg.SimulateOutcome != "" {
		if cfg.SimulateOutcome != "cancel" && current.Status == "awaiting_client" {
			token := cfg.PaymentToken
			if token == "" {
				if IsAcceptedCryptoAsset(cfg.Currency) {
					token = cfg.Currency
				} else {
					token = "USDT"
				}
			}
			network := cfg.PaymentNetwork
			if network == "" {
				if token == "USDT" {
					network = "TRC20"
				} else {
					network = "ERC20"
				}
			}
			confirmed, err := client.ConfirmInvoicePayment(ctx, created.InvoiceID, ConfirmPaymentRequest{
				Currency: token,
				Network:  network,
			})
			if err != nil {
				return err
			}
			if !confirmed.IsTest {
				return fmt.Errorf("%w: POST /v1/invoices/{id}/confirm-payment response did not report is_test=true", ErrSecurity)
			}
			current = confirmed
		}

		simulated, err := client.SimulateInvoicePayment(ctx, created.InvoiceID, cfg.SimulateOutcome)
		if err != nil {
			return err
		}
		if !simulated.IsTest {
			return fmt.Errorf("%w: POST /v1/sandbox/invoices/{id}/simulate-payment response did not report is_test=true", ErrSecurity)
		}
		current = simulated
	}

	fetched, err := client.GetInvoice(ctx, created.InvoiceID)
	if err != nil {
		return err
	}
	if !fetched.IsTest {
		return fmt.Errorf("%w: GET /v1/invoices/{id} response did not report is_test=true", ErrSecurity)
	}
	if fetched.InvoiceID != created.InvoiceID {
		return errors.New("GET /v1/invoices/{id} returned a mismatched invoice_id")
	}
	if !isValidInvoiceStatus(fetched.Status) {
		return errors.New("GET /v1/invoices/{id} returned an invalid or unsafe invoice status")
	}

	if cfg.SimulateOutcome != "" {
		allowedStatuses := simulateOutcomes[cfg.SimulateOutcome]
		if !containsString(allowedStatuses, fetched.Status) {
			return fmt.Errorf(
				"simulated sandbox invoice %s ended in unexpected status %q (expected one of: %s)",
				fetched.InvoiceID, fetched.Status, strings.Join(allowedStatuses, ", "),
			)
		}
		if cfg.SimulateOutcome == "paid_late" && (fetched.PaidLateAt == nil || *fetched.PaidLateAt <= 0) {
			return fmt.Errorf(
				"simulated paid_late sandbox invoice %s did not set a positive paid_late_at timestamp",
				fetched.InvoiceID,
			)
		}
	}

	checkoutURL := fetched.PaymentURL
	if checkoutURL == "" {
		checkoutURL = current.PaymentURL
	}
	safeCheckoutURL, err := ValidateSafeCheckoutURL(checkoutURL)
	if err != nil {
		return err
	}

	if err := exportOutput(ctx, rt.Exporter, outputs, "PAYMOS_INVOICE_ID", fetched.InvoiceID); err != nil {
		return err
	}
	if err := exportOutput(ctx, rt.Exporter, outputs, "PAYMOS_INVOICE_STATUS", fetched.Status); err != nil {
		return err
	}
	if err := exportOutput(ctx, rt.Exporter, outputs, "PAYMOS_CHECKOUT_URL", safeCheckoutURL); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(
		rt.Stdout,
		"%s\n",
		redactor.Scrub(fmt.Sprintf(
			"Paymos sandbox-smoke passed: invoice_id=%s status=%s amount=%s %s is_test=true",
			fetched.InvoiceID, fetched.Status, cfg.Amount, cfg.Currency,
		)),
	)
	return nil
}

func isValidInvoiceStatus(status string) bool {
	if len(status) == 0 || len(status) > 64 {
		return false
	}
	if status[0] < 'a' || status[0] > 'z' {
		return false
	}
	for i := 1; i < len(status); i++ {
		b := status[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_') {
			return false
		}
	}
	return true
}

func exportOutput(ctx context.Context, exporter EnvExporter, outputs map[string]string, key, value string) error {
	outputs[key] = value
	if exporter == nil {
		return nil
	}
	return exporter.Export(ctx, key, value)
}

func generateSmokeOrderID(buildNumber string, nowUnix int64) string {
	cleanBuild := sanitizeHeaderToken(buildNumber, 24)
	if cleanBuild == "" {
		cleanBuild = "local"
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("bitrise-smoke-%s-%d-%s", cleanBuild, nowUnix, hex.EncodeToString(rnd[:]))
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func exitCodeForError(err error) int {
	if errors.Is(err, ErrConfig) {
		return 2
	}
	return 1
}
