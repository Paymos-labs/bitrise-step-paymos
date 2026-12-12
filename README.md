# Paymos Crypto Payments — Official Bitrise Step

A zero-dependency, pure Go 1.22+ Bitrise Step for [Paymos](https://paymos.io) — validate runner clock synchronization against `https://api.paymos.io/v1/time`, verify Paymos `X-Webhook-Signature` HMAC-SHA256 webhooks offline, and run Sandbox checkout smoke tests directly inside Bitrise CI/CD workflows.

## Overview

[Paymos](https://paymos.io) is a custodial crypto payment processor supporting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed token** (`XAUT`) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), with invoice pricing across **45 ISO 4217 fiat currencies**, a **1.0% standard incoming processing fee**, and **no Paymos withdrawal commission**. See the [Paymos Overview](https://paymos.io/docs/overview) and [Supported Currencies](https://paymos.io/docs/supported-currencies) documentation for the complete network and asset matrix.

Paymos uses a **single API origin** (`https://api.paymos.io`) for both Sandbox and Production. Environment isolation is determined strictly by the credential prefix (`pk_test_*` + `sk_test_*` for Sandbox vs `pk_live_*` + `sk_live_*` for Production). See [API Authentication](https://paymos.io/docs/authentication) and [Sandbox Testing](https://paymos.io/docs/testing).

## Features

- **Zero external dependencies**: Pure Go 1.22+ standard library (`go.mod` has zero third-party `require` entries) for fast, auditable builds on Bitrise Linux and macOS stacks.
- **`check-time`**: Calls unauthenticated `GET https://api.paymos.io/v1/time`, measures clock drift, exports `PAYMOS_SERVER_TIME` and `PAYMOS_CLOCK_SKEW_SECONDS`, and fails the Step if skew exceeds `max_clock_skew_seconds` (default `120`).
- **`verify-webhook` (100% offline)**: Verifies Paymos `X-Webhook-Signature` (`t=<unix>,v1=<64-lowercase-hex>`) in constant time across dual-`v1=` headers and comma-separated rotating secrets (`whsec_*`), enforces replay tolerance, guards against deeply nested/duplicate-key/prototype-pollution JSON and unsafe file paths, validates all **18 canonical Paymos webhook event types**, and exports `PAYMOS_WEBHOOK_EVENT_ID` and `PAYMOS_WEBHOOK_EVENT_TYPE`. See [Paymos Webhooks](https://paymos.io/docs/webhooks).
- **`sandbox-smoke`**: Creates a Sandbox invoice (`POST /v1/invoices`), optionally confirms payment (`POST /v1/invoices/{id}/confirm-payment`) and simulates settlement (`POST /v1/sandbox/invoices/{id}/simulate-payment`), reads back and verifies the invoice (`GET /v1/invoices/{id}` with `is_test: true`), and exports `PAYMOS_INVOICE_ID`, `PAYMOS_INVOICE_STATUS`, and `PAYMOS_CHECKOUT_URL` via `envman add` over stdin. **Live credentials (`pk_live_*`, `sk_live_*`), Payout keys (`rk_*`), `rs_*`, and `whsec_*` are strictly refused.**
- **Hardened CI security**: Enforces canonical origin `https://api.paymos.io`, TLS 1.2+, zero HTTP redirects, DNS/IP anti-SSRF dial validation, 1 MiB bounded reads, and automatic redaction of all Paymos credentials and signatures across logs and error messages.

## Usage in `bitrise.yml`

### 1. Check Bitrise Stack Clock Sync (`check-time`)

```yaml
workflows:
  verify_paymos_clock:
    steps:
      - paymos@1:
          inputs:
            - mode: "check-time"
            - max_clock_skew_seconds: "120"
            - timeout_seconds: "15"
```

### 2. Offline Webhook HMAC-SHA256 Verification (`verify-webhook`)

Store your signing secret (or comma-separated rotating secrets `whsec_current,whsec_previous`) in Bitrise Secrets as `$PAYMOS_WEBHOOK_SECRET`:

```yaml
workflows:
  verify_paymos_webhook:
    steps:
      - paymos@1:
          inputs:
            - mode: "verify-webhook"
            - webhook_secret: "$PAYMOS_WEBHOOK_SECRET"
            - webhook_signature: "$PAYMOS_WEBHOOK_SIGNATURE"
            - webhook_payload_file: "tests/fixtures/invoice_paid.json"
            - replay_tolerance_seconds: "300"
```

You can also pass inline raw JSON via `webhook_payload` instead of `webhook_payload_file` (the two inputs are mutually exclusive).

### 3. End-to-End Sandbox Payment Smoke Test (`sandbox-smoke`)

Store your Sandbox Payment credentials (`pk_test_*` and `sk_test_*`) in Bitrise Secrets:

```yaml
workflows:
  paymos_sandbox_smoke:
    steps:
      - paymos@1:
          inputs:
            - mode: "sandbox-smoke"
            - api_key_id: "$PAYMOS_SANDBOX_API_KEY_ID"
            - api_secret: "$PAYMOS_SANDBOX_API_SECRET"
            - project_id: "$PAYMOS_SANDBOX_PROJECT_ID"
            - amount: "10.00"
            - currency: "USD"
            - simulate_outcome: "paid"
            - payment_token: "USDT"
            - payment_network: "TRC20"
```

## Inputs

| Input | Default | Sensitive | Description |
| --- | --- | --- | --- |
| `mode` | `check-time` | No | Mode to execute: `check-time`, `verify-webhook`, or `sandbox-smoke`. |
| `max_clock_skew_seconds` | `120` | No | (`check-time`) Maximum tolerated absolute clock skew in seconds (`0`–`3600`). |
| `webhook_secret` | `""` | **Yes** | (`verify-webhook`) Webhook signing secret (`whsec_*`) or comma-separated rotating secrets. |
| `webhook_signature` | `""` | No | (`verify-webhook`) Raw `X-Webhook-Signature` header (`t=<unix>,v1=<hex>`). |
| `webhook_payload` | `""` | No | (`verify-webhook`) Inline raw JSON payload (mutually exclusive with `webhook_payload_file`). |
| `webhook_payload_file` | `""` | No | (`verify-webhook`) Regular file path to raw JSON payload (max 1 MiB; symlinks and `..` refused). |
| `replay_tolerance_seconds` | `300` | No | (`verify-webhook`) Maximum timestamp drift in seconds (`0`–`86400`). |
| `api_key_id` | `""` | No | (`sandbox-smoke`) Sandbox Payment key ID (`pk_test_*`). Refuses `pk_live_*`, `rk_*`, `rs_*`, `whsec_*`. |
| `api_secret` | `""` | **Yes** | (`sandbox-smoke`) Sandbox API secret (`sk_test_*`). Refuses `sk_live_*`. |
| `project_id` | `""` | No | (`sandbox-smoke`) Sandbox project identifier (`prj_*`). |
| `amount` | `10.00` | No | (`sandbox-smoke`) Positive decimal amount matching Paymos currency precision (`0` for `JPY`/`KRW`/`VND`/`CLP`, `3` for `BHD`/`KWD`, `2` for other fiat and `USDT`/`USDC`/`USD1`/`DAI`, `6` for `XAUT`). |
| `currency` | `USD` | No | (`sandbox-smoke`) One of the 45 supported ISO 4217 fiat codes or 5 crypto assets (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`). |
| `simulate_outcome` | `none` | No | (`sandbox-smoke`) Optional simulation stage: `none`, `paid`, `overpaid`, `underpay`, `cancel`, or `paid_late`. |
| `payment_token` | `""` | No | (`sandbox-smoke`) Optional crypto settlement asset for `confirm-payment` (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`). |
| `payment_network` | `""` | No | (`sandbox-smoke`) Optional deposit network (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`). |
| `timeout_seconds` | `15` | No | Per-request HTTP timeout in seconds (`1`–`120`). |
| `api_base_url` | `https://api.paymos.io` | No | Canonical Paymos API origin. Non-canonical origins are refused. |

## Outputs

Exported to downstream Bitrise Steps via `envman add --key <KEY> --no-expand` with values piped strictly on stdin:

| Output | Mode | Description |
| --- | --- | --- |
| `PAYMOS_SERVER_TIME` | `check-time` | Unix timestamp returned by `GET /v1/time`. |
| `PAYMOS_CLOCK_SKEW_SECONDS` | `check-time` | Absolute clock skew in seconds. |
| `PAYMOS_WEBHOOK_EVENT_ID` | `verify-webhook` | Verified `event_id` from the webhook JSON envelope. |
| `PAYMOS_WEBHOOK_EVENT_TYPE` | `verify-webhook` | Verified canonical Paymos `event_type`. |
| `PAYMOS_INVOICE_ID` | `sandbox-smoke` | Created Sandbox invoice ID (`inv_*`). |
| `PAYMOS_INVOICE_STATUS` | `sandbox-smoke` | Verified invoice status returned by `GET /v1/invoices/{id}`. |
| `PAYMOS_CHECKOUT_URL` | `sandbox-smoke` | Validated HTTPS hosted checkout URL (`payment_url`). |

## Security

See [SECURITY.md](SECURITY.md) for responsible disclosure (`security@paymos.io`) and full threat-model controls.

## License

MIT License — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
