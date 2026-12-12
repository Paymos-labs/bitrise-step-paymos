package paymos

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type recordingExporter struct {
	values map[string]string
}

func (r *recordingExporter) Export(_ context.Context, key, value string) error {
	if r.values == nil {
		r.values = make(map[string]string)
	}
	r.values[key] = value
	return nil
}

func envLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestExecuteCheckTimePassAndFailSkew(t *testing.T) {
	var sawAuthHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/time" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		sawAuthHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server_time":1700000000}`))
	}))
	defer srv.Close()

	// Within tolerance (skew = 5s <= 120s).
	exp := &recordingExporter{}
	var stdout, stderr bytes.Buffer
	res := Execute(context.Background(), Runtime{
		LookupEnv: envLookup(map[string]string{
			"mode":                   "check-time",
			"max_clock_skew_seconds": "120",
		}),
		Clock:      func() time.Time { return time.Unix(1700000005, 0) },
		Exporter:   exp,
		ClientOpts: []ClientOption{WithTestLoopbackBaseURL(srv.URL), WithRetryPolicy(0, 0)},
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	if res.ExitCode != 0 || res.Err != nil {
		t.Fatalf("check-time failed: %+v stderr=%s", res, stderr.String())
	}
	if sawAuthHeader != "" {
		t.Fatalf("GET /v1/time must be unauthenticated, saw Authorization=%q", sawAuthHeader)
	}
	if exp.values["PAYMOS_SERVER_TIME"] != "1700000000" || exp.values["PAYMOS_CLOCK_SKEW_SECONDS"] != "5" {
		t.Fatalf("unexpected exported outputs: %+v", exp.values)
	}

	// Exceeding tolerance (skew = 200s > 120s).
	expFail := &recordingExporter{}
	stderr.Reset()
	resFail := Execute(context.Background(), Runtime{
		LookupEnv: envLookup(map[string]string{
			"mode":                   "check-time",
			"max_clock_skew_seconds": "120",
		}),
		Clock:      func() time.Time { return time.Unix(1700000200, 0) },
		Exporter:   expFail,
		ClientOpts: []ClientOption{WithTestLoopbackBaseURL(srv.URL), WithRetryPolicy(0, 0)},
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	if resFail.ExitCode == 0 || resFail.Err == nil {
		t.Fatal("expected check-time to fail when clock skew exceeds threshold")
	}
	if expFail.values["PAYMOS_CLOCK_SKEW_SECONDS"] != "200" {
		t.Fatalf("expected skew to still be exported on failure, got %+v", expFail.values)
	}
}

func TestExecuteVerifyWebhookInlineAndFile(t *testing.T) {
	const (
		secret  = "whsec_test_secret"
		rawBody = `{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}`
		header  = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
	)

	// 1. Inline payload.
	exp := &recordingExporter{}
	var stdout, stderr bytes.Buffer
	res := Execute(context.Background(), Runtime{
		LookupEnv: envLookup(map[string]string{
			"mode":                     "verify-webhook",
			"webhook_secret":           secret,
			"webhook_signature":        header,
			"webhook_payload":          rawBody,
			"replay_tolerance_seconds": "300",
		}),
		Clock:    func() time.Time { return time.Unix(1700000000, 0) },
		Exporter: exp,
		Stdout:   &stdout,
		Stderr:   &stderr,
	})
	if res.ExitCode != 0 || res.Err != nil {
		t.Fatalf("verify-webhook inline failed: %+v stderr=%s", res, stderr.String())
	}
	if exp.values["PAYMOS_WEBHOOK_EVENT_ID"] != "evt_123" || exp.values["PAYMOS_WEBHOOK_EVENT_TYPE"] != "invoice.paid" {
		t.Fatalf("unexpected outputs: %+v", exp.values)
	}
	if strings.Contains(stdout.String(), secret) || strings.Contains(stdout.String(), "8f628229") {
		t.Fatalf("stdout leaked secret/signature: %s", stdout.String())
	}

	// 2. File payload.
	payloadFile := filepath.Join(t.TempDir(), "webhook.json")
	if err := os.WriteFile(payloadFile, []byte(rawBody), 0o600); err != nil {
		t.Fatal(err)
	}
	expFile := &recordingExporter{}
	resFile := Execute(context.Background(), Runtime{
		LookupEnv: envLookup(map[string]string{
			"mode":                 "verify-webhook",
			"webhook_secret":       "whsec_other," + secret,
			"webhook_signature":    header,
			"webhook_payload_file": payloadFile,
		}),
		Clock:    func() time.Time { return time.Unix(1700000000, 0) },
		Exporter: expFile,
		Stdout:   &stdout,
		Stderr:   &stderr,
	})
	if resFile.ExitCode != 0 || expFile.values["PAYMOS_WEBHOOK_EVENT_ID"] != "evt_123" {
		t.Fatalf("verify-webhook file failed: %+v", resFile)
	}
}

func TestExecuteSandboxSmokeEndToEnd(t *testing.T) {
	const (
		apiKey    = "pk_test_bitrise_ci_key"
		apiSecret = "sk_test_bitrise_ci_secret"
		projectID = "prj_bitrise_sandbox"
		invoiceID = "inv_smoke_777"
		fixedTS   = int64(1700000000)
	)

	var routeLog []string
	currentStatus := "awaiting_client"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		routeLog = append(routeLog, r.Method+" "+r.URL.Path)

		// Verify canonical Paymos HMAC-SHA256 signature on every request!
		ts := r.Header.Get("X-Request-Timestamp")
		wantAuth := AuthorizationHeader(apiKey, apiSecret, ts, r.Method, r.URL.Path, "", body)
		if gotAuth := r.Header.Get("Authorization"); gotAuth != wantAuth {
			t.Errorf("HMAC mismatch on %s %s:\n got %q\nwant %q", r.Method, r.URL.Path, gotAuth, wantAuth)
			http.Error(w, `{"code":"invalid_signature","detail":"bad sig"}`, http.StatusUnauthorized)
			return
		}
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "paymos-") {
			t.Errorf("User-Agent must start with paymos-, got %q", r.Header.Get("User-Agent"))
		}

		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/invoices":
			var req CreateInvoiceRequest
			if err := json.Unmarshal(body, &req); err != nil {
				t.Errorf("bad create body: %v", err)
			}
			if req.ProjectID != projectID || req.Amount != "10.00" || req.Currency != "USD" || req.ExternalOrderID == "" || strings.HasPrefix(req.ExternalOrderID, "wgt_") {
				t.Errorf("unexpected create payload: %+v", req)
			}
			currentStatus = "awaiting_client"
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"invoice_id":%q,"project_id":%q,"status":%q,"is_final":false,"is_test":true,"payment_url":"https://pay.paymos.io/i/%s"}`,
				invoiceID, projectID, currentStatus, invoiceID)

		case "POST /v1/invoices/" + invoiceID + "/confirm-payment":
			var req ConfirmPaymentRequest
			if err := json.Unmarshal(body, &req); err != nil {
				t.Errorf("bad confirm body: %v", err)
			}
			if req.Currency != "USDT" || req.Network != "TRC20" {
				t.Errorf("unexpected confirm payload: %+v", req)
			}
			currentStatus = "awaiting_payment"
			_, _ = fmt.Fprintf(w, `{"invoice_id":%q,"project_id":%q,"status":%q,"is_final":false,"is_test":true,"payment_url":"https://pay.paymos.io/i/%s"}`,
				invoiceID, projectID, currentStatus, invoiceID)

		case "POST /v1/sandbox/invoices/" + invoiceID + "/simulate-payment":
			var req SimulatePaymentRequest
			if err := json.Unmarshal(body, &req); err != nil {
				t.Errorf("bad simulate body: %v", err)
			}
			if req.Stage != "paid" {
				t.Errorf("unexpected stage: %q", req.Stage)
			}
			currentStatus = "paid"
			_, _ = fmt.Fprintf(w, `{"invoice_id":%q,"project_id":%q,"status":%q,"is_final":true,"is_test":true,"payment_url":"https://pay.paymos.io/i/%s"}`,
				invoiceID, projectID, currentStatus, invoiceID)

		case "GET /v1/invoices/" + invoiceID:
			_, _ = fmt.Fprintf(w, `{"invoice_id":%q,"project_id":%q,"status":%q,"is_final":true,"is_test":true,"payment_url":"https://pay.paymos.io/i/%s"}`,
				invoiceID, projectID, currentStatus, invoiceID)

		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	exp := &recordingExporter{}
	var stdout, stderr bytes.Buffer
	res := Execute(context.Background(), Runtime{
		LookupEnv: envLookup(map[string]string{
			"mode":                 "sandbox-smoke",
			"api_key_id":           apiKey,
			"api_secret":           apiSecret,
			"project_id":           projectID,
			"amount":               "10.00",
			"currency":             "USD",
			"simulate_outcome":     "paid",
			"BITRISE_BUILD_NUMBER": "42",
			"BITRISE_BUILD_SLUG":   "slug-abc",
		}),
		Clock:      func() time.Time { return time.Unix(fixedTS, 0) },
		Exporter:   exp,
		ClientOpts: []ClientOption{WithTestLoopbackBaseURL(srv.URL), WithRetryPolicy(0, 0)},
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	if res.ExitCode != 0 || res.Err != nil {
		t.Fatalf("sandbox-smoke failed: %+v stderr=%s", res, stderr.String())
	}

	wantRoutes := []string{
		"POST /v1/invoices",
		"POST /v1/invoices/" + invoiceID + "/confirm-payment",
		"POST /v1/sandbox/invoices/" + invoiceID + "/simulate-payment",
		"GET /v1/invoices/" + invoiceID,
	}
	if strings.Join(routeLog, ",") != strings.Join(wantRoutes, ",") {
		t.Fatalf("route sequence mismatch:\n got %v\nwant %v", routeLog, wantRoutes)
	}
	if exp.values["PAYMOS_INVOICE_ID"] != invoiceID ||
		exp.values["PAYMOS_INVOICE_STATUS"] != "paid" ||
		exp.values["PAYMOS_CHECKOUT_URL"] != "https://pay.paymos.io/i/"+invoiceID {
		t.Fatalf("unexpected exported outputs: %+v", exp.values)
	}
	if strings.Contains(stdout.String(), apiKey) || strings.Contains(stdout.String(), apiSecret) {
		t.Fatalf("stdout leaked credentials: %s", stdout.String())
	}
}

func TestExecuteSandboxSmokeRejectsLiveKeysAndNonTestResponse(t *testing.T) {
	// 1. Live key must fail before any HTTP call and must not appear in stderr.
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	res := Execute(context.Background(), Runtime{
		LookupEnv: envLookup(map[string]string{
			"mode":       "sandbox-smoke",
			"api_key_id": "pk_live_NEVER_ALLOW_999",
			"api_secret": "sk_live_NEVER_ALLOW_888",
			"project_id": "prj_1",
		}),
		ClientOpts: []ClientOption{WithTestLoopbackBaseURL(srv.URL)},
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	if res.ExitCode == 0 || called {
		t.Fatalf("live key must fail without network call: exit=%d called=%v", res.ExitCode, called)
	}
	if strings.Contains(stderr.String(), "pk_live_NEVER_ALLOW_999") || strings.Contains(stderr.String(), "sk_live_NEVER_ALLOW_888") {
		t.Fatalf("stderr leaked live credentials: %s", stderr.String())
	}

	// 2. Non-sandbox response (is_test: false) must fail closed.
	srvLiveResp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"invoice_id":"inv_prod_1","project_id":"prj_1","status":"awaiting_client","is_test":false}`))
	}))
	defer srvLiveResp.Close()

	stderr.Reset()
	res2 := Execute(context.Background(), Runtime{
		LookupEnv: envLookup(map[string]string{
			"mode":       "sandbox-smoke",
			"api_key_id": "pk_test_valid",
			"api_secret": "sk_test_valid",
			"project_id": "prj_1",
			"amount":     "10.00",
			"currency":   "USD",
		}),
		ClientOpts: []ClientOption{WithTestLoopbackBaseURL(srvLiveResp.URL), WithRetryPolicy(0, 0)},
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	if res2.ExitCode == 0 || !strings.Contains(stderr.String(), "is_test=true") {
		t.Fatalf("expected is_test=false response to fail closed: exit=%d stderr=%s", res2.ExitCode, stderr.String())
	}
}

func TestExecuteSandboxSmokeNoSimAndCancel(t *testing.T) {
	const (
		apiKey    = "pk_test_smoke_key"
		apiSecret = "sk_test_smoke_secret"
		projectID = "prj_smoke_2"
		invoiceID = "inv_smoke_888"
	)

	cases := []struct {
		name           string
		simOutcome     string
		wantRoutes     []string
		wantEndStatus  string
		simulateStatus string
	}{
		{
			name:          "no_simulation",
			simOutcome:    "none",
			wantRoutes:    []string{"POST /v1/invoices", "GET /v1/invoices/" + invoiceID},
			wantEndStatus: "awaiting_client",
		},
		{
			name:           "cancel_skips_confirm",
			simOutcome:     "cancel",
			wantRoutes:     []string{"POST /v1/invoices", "POST /v1/sandbox/invoices/" + invoiceID + "/simulate-payment", "GET /v1/invoices/" + invoiceID},
			wantEndStatus:  "cancelled",
			simulateStatus: "cancelled",
		},
		{
			name:           "overpaid_confirms_then_simulates",
			simOutcome:     "overpaid",
			wantRoutes:     []string{"POST /v1/invoices", "POST /v1/invoices/" + invoiceID + "/confirm-payment", "POST /v1/sandbox/invoices/" + invoiceID + "/simulate-payment", "GET /v1/invoices/" + invoiceID},
			wantEndStatus:  "paid_over",
			simulateStatus: "paid_over",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var routes []string
			status := "awaiting_client"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				routes = append(routes, r.Method+" "+r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/invoices":
					status = "awaiting_client"
					w.WriteHeader(http.StatusCreated)
				case "POST /v1/invoices/" + invoiceID + "/confirm-payment":
					status = "awaiting_payment"
				case "POST /v1/sandbox/invoices/" + invoiceID + "/simulate-payment":
					status = tc.simulateStatus
				}
				_, _ = fmt.Fprintf(w, `{"invoice_id":%q,"project_id":%q,"status":%q,"is_test":true,"payment_url":"https://pay.paymos.io/i/%s"}`,
					invoiceID, projectID, status, invoiceID)
			}))
			defer srv.Close()

			exp := &recordingExporter{}
			var stdout, stderr bytes.Buffer
			res := Execute(context.Background(), Runtime{
				LookupEnv: envLookup(map[string]string{
					"mode":             "sandbox-smoke",
					"api_key_id":       apiKey,
					"api_secret":       apiSecret,
					"project_id":       projectID,
					"amount":           "1000",
					"currency":         "JPY",
					"simulate_outcome": tc.simOutcome,
				}),
				Clock:      func() time.Time { return time.Unix(1700000000, 0) },
				Exporter:   exp,
				ClientOpts: []ClientOption{WithTestLoopbackBaseURL(srv.URL), WithRetryPolicy(0, 0)},
				Stdout:     &stdout,
				Stderr:     &stderr,
			})
			if res.ExitCode != 0 || res.Err != nil {
				t.Fatalf("%s failed: %+v stderr=%s", tc.name, res, stderr.String())
			}
			if strings.Join(routes, ",") != strings.Join(tc.wantRoutes, ",") {
				t.Fatalf("%s routes mismatch:\n got %v\nwant %v", tc.name, routes, tc.wantRoutes)
			}
			if exp.values["PAYMOS_INVOICE_STATUS"] != tc.wantEndStatus {
				t.Fatalf("%s status = %q, want %q", tc.name, exp.values["PAYMOS_INVOICE_STATUS"], tc.wantEndStatus)
			}
		})
	}
}

func TestExecuteSandboxSmokePaidLateAndStatusValidation(t *testing.T) {
	const (
		apiKey    = "pk_test_late_key"
		apiSecret = "sk_test_late_secret"
		projectID = "prj_late_1"
		invoiceID = "inv_late_999"
	)

	// M3: paid_late with positive paid_late_at succeeds; missing paid_late_at fails closed.
	for _, tc := range []struct {
		name      string
		getResp   string
		wantExit  int
		wantInErr string
	}{
		{
			name:     "paid_late_with_timestamp_passes",
			getResp:  `{"invoice_id":"inv_late_999","project_id":"prj_late_1","status":"expired","is_final":true,"is_test":true,"paid_late_at":1700003600,"payment_url":"https://pay.paymos.io/i/inv_late_999"}`,
			wantExit: 0,
		},
		{
			name:      "paid_late_missing_timestamp_fails",
			getResp:   `{"invoice_id":"inv_late_999","project_id":"prj_late_1","status":"expired","is_final":true,"is_test":true,"payment_url":"https://pay.paymos.io/i/inv_late_999"}`,
			wantExit:  1,
			wantInErr: "paid_late_at",
		},
		{
			name:      "unsafe_status_rejected_before_envman",
			getResp:   `{"invoice_id":"inv_late_999","project_id":"prj_late_1","status":"expired\nEVIL=1","is_final":true,"is_test":true,"paid_late_at":1700003600,"payment_url":"https://pay.paymos.io/i/inv_late_999"}`,
			wantExit:  1,
			wantInErr: "invalid or unsafe invoice status",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/invoices":
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"invoice_id":"inv_late_999","project_id":"prj_late_1","status":"awaiting_client","is_test":true,"payment_url":"https://pay.paymos.io/i/inv_late_999"}`))
				case "POST /v1/invoices/" + invoiceID + "/confirm-payment":
					_, _ = w.Write([]byte(`{"invoice_id":"inv_late_999","project_id":"prj_late_1","status":"awaiting_payment","is_test":true,"payment_url":"https://pay.paymos.io/i/inv_late_999"}`))
				case "POST /v1/sandbox/invoices/" + invoiceID + "/simulate-payment":
					_, _ = w.Write([]byte(tc.getResp))
				case "GET /v1/invoices/" + invoiceID:
					_, _ = w.Write([]byte(tc.getResp))
				}
			}))
			defer srv.Close()

			exp := &recordingExporter{}
			var stdout, stderr bytes.Buffer
			res := Execute(context.Background(), Runtime{
				LookupEnv: envLookup(map[string]string{
					"mode":             "sandbox-smoke",
					"api_key_id":       apiKey,
					"api_secret":       apiSecret,
					"project_id":       projectID,
					"amount":           "10.00",
					"currency":         "USD",
					"simulate_outcome": "paid_late",
				}),
				Clock:      func() time.Time { return time.Unix(1700000000, 0) },
				Exporter:   exp,
				ClientOpts: []ClientOption{WithTestLoopbackBaseURL(srv.URL), WithRetryPolicy(0, 0)},
				Stdout:     &stdout,
				Stderr:     &stderr,
			})
			if res.ExitCode != tc.wantExit {
				t.Fatalf("%s: exit=%d, want %d (stderr=%s)", tc.name, res.ExitCode, tc.wantExit, stderr.String())
			}
			if tc.wantInErr != "" && !strings.Contains(stderr.String(), tc.wantInErr) {
				t.Fatalf("%s: expected stderr to contain %q, got %q", tc.name, tc.wantInErr, stderr.String())
			}
		})
	}
}
