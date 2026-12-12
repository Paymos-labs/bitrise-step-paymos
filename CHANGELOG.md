# Changelog

All notable changes to `bitrise-step-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-12

### Added
- Zero-dependency pure Go 1.22+ Bitrise Step (`github.com/Paymos-labs/bitrise-step-paymos`).
- `check-time` mode: unauthenticated `GET https://api.paymos.io/v1/time` reachability and clock-skew gate exporting `PAYMOS_SERVER_TIME` and `PAYMOS_CLOCK_SKEW_SECONDS`.
- `verify-webhook` mode: 100% offline constant-time HMAC-SHA256 verification of Paymos `X-Webhook-Signature` headers (`t=<unix>,v1=<hex>`) with dual-`v1=` header and comma-separated secret rotation support, replay tolerance, bounded file reads, strict JSON safety & 18-event envelope checks, exporting `PAYMOS_WEBHOOK_EVENT_ID` and `PAYMOS_WEBHOOK_EVENT_TYPE`.
- `sandbox-smoke` mode: end-to-end Paymos Sandbox invoice creation, optional payment confirmation and simulation (`paid`, `overpaid`, `underpay`, `cancel`, `paid_late`), read-back verification (`is_test: true`), ISO 4217 currency minor-unit validation, and strict fail-closed Sandbox credential enforcement (`pk_test_*` + `sk_test_*` only), exporting `PAYMOS_INVOICE_ID`, `PAYMOS_INVOICE_STATUS`, and `PAYMOS_CHECKOUT_URL`.
- Hardened `envman` export piping values strictly via stdin (never argv), automatic secret redaction across logs and errors, no-redirect TLS 1.2+ transport with DNS/IP SSRF protection, and full 20/20 Paymos SDK conformance vector parity.
