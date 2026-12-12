package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/Paymos-labs/bitrise-step-paymos/internal/paymos"
)

func TestMainPackageIntegrationVerifyWebhook(t *testing.T) {
	var stdout, stderr bytes.Buffer
	env := map[string]string{
		"mode":              "verify-webhook",
		"webhook_secret":    "whsec_test_secret",
		"webhook_signature": "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
		"webhook_payload":   `{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}`,
	}
	res := paymos.Execute(context.Background(), paymos.Runtime{
		LookupEnv: func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		},
		Clock:  func() time.Time { return time.Unix(1700000000, 0) },
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if res.ExitCode != 0 {
		t.Fatalf("expected exit code 0, got %d (stderr=%s)", res.ExitCode, stderr.String())
	}
	if res.Outputs["PAYMOS_WEBHOOK_EVENT_ID"] != "evt_123" || res.Outputs["PAYMOS_WEBHOOK_EVENT_TYPE"] != "invoice.paid" {
		t.Fatalf("unexpected outputs: %+v", res.Outputs)
	}
}
