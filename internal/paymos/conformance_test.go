package paymos

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestConformanceVectorsAll20 pins every single signing and webhook test vector from
// plugins/sdk-conformance/contract.json (3 API signing vectors + 1 dual-v1 webhook vector
// + 16 TON webhook vectors = 20/20 exact conformance parity).
func TestConformanceVectorsAll20(t *testing.T) {
	t.Run("01_post_signing", func(t *testing.T) {
		body := []byte(`{"amount":"10.00"}`)
		const wantBodyHash = "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
		const wantSig = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
		const wantAuth = "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="

		if got := BodySHA256(body); got != wantBodyHash {
			t.Fatalf("BodySHA256 mismatch: got %q, want %q", got, wantBodyHash)
		}
		canonical := StringToSign("1700000000", "POST", "/v1/invoices", "", body)
		if got := SignRequest("sk_test_secret", canonical); got != wantSig {
			t.Fatalf("SignRequest mismatch: got %q, want %q", got, wantSig)
		}
		if got := AuthorizationHeader("pk_test_key", "sk_test_secret", "1700000000", "POST", "/v1/invoices", "", body); got != wantAuth {
			t.Fatalf("AuthorizationHeader mismatch: got %q, want %q", got, wantAuth)
		}
	})

	t.Run("02_post_empty_body_signing", func(t *testing.T) {
		const wantSig = "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
		const wantAuth = "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="

		if got := BodySHA256(nil); got != "" {
			t.Fatalf("empty body hash must be empty string, got %q", got)
		}
		if got := BodySHA256([]byte{}); got != "" {
			t.Fatalf("zero-length body hash must be empty string, got %q", got)
		}
		canonical := StringToSign("1700000000", "POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", nil)
		if got := SignRequest("sk_test_secret", canonical); got != wantSig {
			t.Fatalf("SignRequest mismatch: got %q, want %q", got, wantSig)
		}
		if got := AuthorizationHeader("pk_test_key", "sk_test_secret", "1700000000", "POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", nil); got != wantAuth {
			t.Fatalf("AuthorizationHeader mismatch: got %q, want %q", got, wantAuth)
		}
	})

	t.Run("03_get_query_signing", func(t *testing.T) {
		const wantQuery = "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
		const wantSig = "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="

		query, err := BuildQuery(map[string][]string{
			"status":     {"paid_over", "paid"},
			"project_id": {"prj/a"},
			"limit":      {"50"},
		})
		if err != nil {
			t.Fatalf("BuildQuery failed: %v", err)
		}
		if query != wantQuery {
			t.Fatalf("BuildQuery mismatch: got %q, want %q", query, wantQuery)
		}
		canonical := StringToSign("1700000000", "GET", "/v1/invoices", query, nil)
		if got := SignRequest("sk_test_secret", canonical); got != wantSig {
			t.Fatalf("GET signature mismatch: got %q, want %q", got, wantSig)
		}
	})

	t.Run("04_webhook_dual_v1", func(t *testing.T) {
		const secret = "whsec_test_secret"
		const rawBody = `{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}`
		const wantDigest = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
		const header = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"

		computed, err := ComputeWebhookV1Signature(secret, 1700000000, []byte(rawBody))
		if err != nil {
			t.Fatalf("ComputeWebhookV1Signature failed: %v", err)
		}
		if computed != wantDigest {
			t.Fatalf("webhook digest mismatch: got %q, want %q", computed, wantDigest)
		}

		res, err := VerifyWebhook(WebhookVerificationOptions{
			RawBody:          []byte(rawBody),
			SignatureHeader:  header,
			Secrets:          [][]byte{[]byte(secret)},
			ToleranceSeconds: 300,
			Now:              time.Unix(1700000000, 0),
		})
		if err != nil {
			t.Fatalf("VerifyWebhook failed: %v", err)
		}
		if res.EventID != "evt_123" || res.EventType != "invoice.paid" || res.Version != 1 || res.SignatureCount != 2 {
			t.Fatalf("unexpected verification result: %+v", res)
		}
	})

	type expectAssert struct {
		path  []string
		value any
	}
	type tonVector struct {
		name      string
		eventID   string
		eventType string
		version   int64
		header    string
		rawBody   string
		expect    []expectAssert
	}

	const (
		tonSecret       = "whsec_sdk_fixture"
		tonRawAddr      = "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"
		tonRawContract  = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"
		tonFriendlyAddr = "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"
		tonFriendlyJet  = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"
	)

	// Vectors 05 through 20: all 16 synthetic signed TON webhook vectors from contract.json.
	tonVectors := []tonVector{
		{
			name:      "05_ton_invoice_raw",
			eventID:   "evt_invoice_raw",
			eventType: "invoice.paid",
			version:   1,
			header:    "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
			rawBody:   `{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}`,
			expect: []expectAssert{
				{[]string{"payment", "address"}, tonRawAddr},
				{[]string{"payment", "contract_address"}, tonRawContract},
				{[]string{"payment", "expected"}, "10.50"},
				{[]string{"payment", "network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
		{
			name:      "06_ton_withdrawal_raw",
			eventID:   "evt_withdrawal_raw",
			eventType: "withdrawal.completed",
			version:   1,
			header:    "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
			rawBody:   `{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}`,
			expect: []expectAssert{
				{[]string{"destination_address"}, tonRawAddr},
				{[]string{"amount"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
		{
			name:      "07_ton_refund_raw",
			eventID:   "evt_refund_raw",
			eventType: "withdrawal.completed",
			version:   1,
			header:    "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
			rawBody:   `{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}`,
			expect: []expectAssert{
				{[]string{"destination_address"}, tonRawAddr},
				{[]string{"first_sender"}, tonRawAddr},
				{[]string{"amount"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
				{[]string{"invoice_id"}, "inv_1"},
				{[]string{"mode"}, "overpayment"},
				{[]string{"external_order_id"}, "refund-order-1"},
				{[]string{"is_final"}, true},
				{[]string{"created_at"}, int64(1700000000)},
				{[]string{"completed_at"}, int64(1700000000)},
			},
		},
		{
			name:      "08_ton_channel_deposit_raw",
			eventID:   "evt_channel_deposit_raw",
			eventType: "payment_channel.deposit.confirmed",
			version:   1,
			header:    "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
			rawBody:   `{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}`,
			expect: []expectAssert{
				{[]string{"contract_address"}, tonRawContract},
				{[]string{"source_address"}, tonRawAddr},
				{[]string{"destination_address"}, tonRawAddr},
				{[]string{"gross"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
		{
			name:      "09_ton_invoice_friendly",
			eventID:   "evt_invoice_friendly",
			eventType: "invoice.paid",
			version:   1,
			header:    "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
			rawBody:   `{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}`,
			expect: []expectAssert{
				{[]string{"payment", "address"}, tonFriendlyAddr},
				{[]string{"payment", "contract_address"}, tonFriendlyJet},
				{[]string{"payment", "expected"}, "10.50"},
				{[]string{"payment", "network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
		{
			name:      "10_ton_withdrawal_friendly",
			eventID:   "evt_withdrawal_friendly",
			eventType: "withdrawal.completed",
			version:   1,
			header:    "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
			rawBody:   `{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}`,
			expect: []expectAssert{
				{[]string{"destination_address"}, tonFriendlyAddr},
				{[]string{"amount"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
		{
			name:      "11_ton_refund_friendly",
			eventID:   "evt_refund_friendly",
			eventType: "withdrawal.completed",
			version:   1,
			header:    "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
			rawBody:   `{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}`,
			expect: []expectAssert{
				{[]string{"destination_address"}, tonFriendlyAddr},
				{[]string{"first_sender"}, tonFriendlyAddr},
				{[]string{"amount"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
				{[]string{"invoice_id"}, "inv_1"},
				{[]string{"mode"}, "overpayment"},
				{[]string{"external_order_id"}, "refund-order-1"},
				{[]string{"is_final"}, true},
				{[]string{"created_at"}, int64(1700000000)},
				{[]string{"completed_at"}, int64(1700000000)},
				{[]string{"type"}, "refund"},
				{[]string{"project_id"}, "prj_1"},
			},
		},
		{
			name:      "12_ton_channel_deposit_friendly",
			eventID:   "evt_channel_deposit_friendly",
			eventType: "payment_channel.deposit.confirmed",
			version:   1,
			header:    "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
			rawBody:   `{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}`,
			expect: []expectAssert{
				{[]string{"contract_address"}, tonFriendlyJet},
				{[]string{"source_address"}, tonFriendlyAddr},
				{[]string{"destination_address"}, tonFriendlyAddr},
				{[]string{"gross"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
		{
			name:      "13_ton_invoice_v1",
			eventID:   "evt_invoice_v1",
			eventType: "invoice.paid",
			version:   1,
			header:    "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
			rawBody:   `{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}`,
			expect: []expectAssert{
				{[]string{"payment", "address"}, tonRawAddr},
				{[]string{"payment", "contract_address"}, tonRawContract},
				{[]string{"payment", "expected"}, "10.50"},
				{[]string{"payment", "network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
		{
			name:      "14_ton_withdrawal_v1",
			eventID:   "evt_withdrawal_v1",
			eventType: "withdrawal.completed",
			version:   1,
			header:    "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
			rawBody:   `{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}`,
			expect: []expectAssert{
				{[]string{"destination_address"}, tonRawAddr},
				{[]string{"amount"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
		{
			name:      "15_ton_refund_v1",
			eventID:   "evt_refund_v1",
			eventType: "withdrawal.completed",
			version:   1,
			header:    "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
			rawBody:   `{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}`,
			expect: []expectAssert{
				{[]string{"destination_address"}, tonRawAddr},
				{[]string{"first_sender"}, tonRawAddr},
				{[]string{"amount"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
				{[]string{"type"}, "refund"},
				{[]string{"invoice_id"}, "inv_1"},
			},
		},
		{
			name:      "16_ton_channel_deposit_v1",
			eventID:   "evt_channel_deposit_v1",
			eventType: "payment_channel.deposit.confirmed",
			version:   1,
			header:    "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
			rawBody:   `{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}`,
			expect: []expectAssert{
				{[]string{"contract_address"}, tonRawContract},
				{[]string{"source_address"}, tonRawAddr},
				{[]string{"destination_address"}, tonRawAddr},
				{[]string{"gross"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
		{
			name:      "17_ton_invoice_v2",
			eventID:   "evt_invoice_v2",
			eventType: "invoice.paid",
			version:   2,
			header:    "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
			rawBody:   `{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}`,
			expect: []expectAssert{
				{[]string{"payment", "address"}, tonFriendlyAddr},
				{[]string{"payment", "contract_address"}, tonFriendlyJet},
				{[]string{"payment", "expected"}, "10.50"},
				{[]string{"payment", "network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
		{
			name:      "18_ton_withdrawal_v2",
			eventID:   "evt_withdrawal_v2",
			eventType: "withdrawal.completed",
			version:   2,
			header:    "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
			rawBody:   `{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}`,
			expect: []expectAssert{
				{[]string{"destination_address"}, tonFriendlyAddr},
				{[]string{"amount"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
		{
			name:      "19_ton_refund_v2",
			eventID:   "evt_refund_v2",
			eventType: "withdrawal.completed",
			version:   2,
			header:    "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
			rawBody:   `{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}`,
			expect: []expectAssert{
				{[]string{"destination_address"}, tonFriendlyAddr},
				{[]string{"first_sender"}, tonFriendlyAddr},
				{[]string{"amount"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
				{[]string{"type"}, "refund"},
				{[]string{"invoice_id"}, "inv_1"},
			},
		},
		{
			name:      "20_ton_channel_deposit_v2",
			eventID:   "evt_channel_deposit_v2",
			eventType: "payment_channel.deposit.confirmed",
			version:   2,
			header:    "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
			rawBody:   `{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}`,
			expect: []expectAssert{
				{[]string{"contract_address"}, tonFriendlyJet},
				{[]string{"source_address"}, tonFriendlyAddr},
				{[]string{"destination_address"}, tonFriendlyAddr},
				{[]string{"gross"}, "10.50"},
				{[]string{"network"}, "TON"},
				{[]string{"is_test"}, false},
			},
		},
	}

	if len(tonVectors) != 16 {
		t.Fatalf("expected 16 TON conformance vectors, got %d", len(tonVectors))
	}

	for _, vec := range tonVectors {
		vec := vec
		t.Run(vec.name, func(t *testing.T) {
			res, err := VerifyWebhook(WebhookVerificationOptions{
				RawBody:          []byte(vec.rawBody),
				SignatureHeader:  vec.header,
				Secrets:          [][]byte{[]byte(tonSecret)},
				ToleranceSeconds: 300,
				Now:              time.Unix(1700000000, 0),
			})
			if err != nil {
				t.Fatalf("%s failed verification: %v", vec.name, err)
			}
			if res.EventID != vec.eventID {
				t.Fatalf("event_id mismatch: got %q, want %q", res.EventID, vec.eventID)
			}
			if res.EventType != vec.eventType {
				t.Fatalf("event_type mismatch: got %q, want %q", res.EventType, vec.eventType)
			}
			if res.Version != vec.version {
				t.Fatalf("version mismatch: got %d, want %d", res.Version, vec.version)
			}
			for _, exp := range vec.expect {
				got, ok := lookupNested(res.Data, exp.path)
				if !ok {
					t.Fatalf("expected path %v missing in data", exp.path)
				}
				if wantInt, isInt := exp.value.(int64); isInt {
					gotInt, ok := jsonInt64(got)
					if !ok || gotInt != wantInt {
						t.Fatalf("path %v: got %#v, want %d", exp.path, got, wantInt)
					}
					continue
				}
				if got != exp.value {
					t.Fatalf("path %v: got %#v, want %#v", exp.path, got, exp.value)
				}
			}
		})
	}
}

func TestConformanceProblemDetails(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		wantCode   string
		wantDetail string
	}{
		{
			name:       "flat_409",
			status:     409,
			body:       `{"type":"about:blank","title":"Conflict","status":409,"detail":"Conflict.","code":"conflict","field":"client_request_id"}`,
			wantCode:   "conflict",
			wantDetail: "Conflict.",
		},
		{
			name:       "multi_400",
			status:     400,
			body:       `{"type":"about:blank","title":"Bad Request","status":400,"detail":"Validation failed.","code":"validation_failed","errors":[{"code":"field_required","field":"address","message":"Required."}]}`,
			wantCode:   "validation_failed",
			wantDetail: "Validation failed.",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tc.status,
					Header:     http.Header{"Content-Type": []string{"application/problem+json"}},
					Body:       io.NopCloser(strings.NewReader(tc.body)),
				}, nil
			})
			client, err := NewClient(
				WithCredentials("pk_test_key", "sk_test_secret"),
				WithTransport(rt),
				WithRetryPolicy(0, 0),
			)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			_, err = client.CreateInvoice(context.Background(), CreateInvoiceRequest{
				ProjectID:       "prj_1",
				Amount:          "10.00",
				Currency:        "USD",
				ExternalOrderID: "order-1",
			})
			apiErr, ok := err.(*APIError)
			if !ok {
				t.Fatalf("expected *APIError, got %T (%v)", err, err)
			}
			if apiErr.StatusCode != tc.status || apiErr.Code != tc.wantCode || apiErr.Detail != tc.wantDetail {
				t.Fatalf("unexpected APIError: %+v", apiErr)
			}
		})
	}
}

func lookupNested(m map[string]any, path []string) (any, bool) {
	var cur any = m
	for _, seg := range path {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = obj[seg]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}
