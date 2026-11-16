# Changelog

All notable product-facing changes to InboxReady are tracked here.

## 1.3.0 - 2026-11-16

- Redesigned the homepage and email checker around three jobs: check a domain, explain a result to someone else, or integrate the API. The domain field explains what to enter without asking for an email address.
- Added a plain-language action list and a linkable technical evidence view to example and private reports. Both read the same snapshot without consuming quota. Printed reports include both views.
- Live results now show next steps before DNS evidence and raw JSON. Live and saved reports share the same labels and guidance.

## 1.2.0 - 2026-11-16

- Added a public, clearly fictional sample report at `/reports/example`. Opening it neither queries DNS nor uses audit quota.
- Added printable, account-private reports with ordered actions, plain-text handoff briefs, per-protocol evidence, and same-domain score/status comparisons. Opening a historical report compares against its preceding snapshot, not the latest one.
- Linked saved reports directly from successful dashboard audits, dashboard history, and the latest playbook. Existing JSON endpoints are unchanged.
- Fixed dashboard batch submissions that omitted the CSRF header, simplified live results, and made validation errors readable.

## 1.1.0 - 2026-11-13

### Added

- Redesigned homepage with a free domain-check entry point, clearly labeled example report, interactive protocol explorer, code-language switcher, copy controls, and accessible FAQ disclosure.
- Plan recommendation tool backed by enforced audit quotas, with plan choices retained through signup and sign-in.
- Dashboard getting-started checklist, one-time key copy, password visibility control, responsive navigation, and reduced-motion support.
- Launch guide covering payment activation, persistent hosting, first-customer acquisition, and outstanding integration setup.

### Improved

- Pricing describes shipped capabilities and hard usage limits rather than future features, SLA promises, or unimplemented overages.
- Checkout and billing portal return to the dashboard; existing subscriptions cannot create a second checkout subscription.
- Checkout requires a configured Stripe key, webhook secret and plan price ID. Payment-return messaging waits for webhook confirmation.
- Browser-storage failures no longer hide successful audit results; code examples use the configured API origin.
- Render's single-instance Blueprint mounts a persistent disk for accounts and audit exports. Vercel is documented as a disposable preview until storage is migrated.

### Security

- API and browser signup both respect the public signup switch. A dashboard link alone cannot spend an account's audit quota.
- Queued audits have a single execution owner, so repeated run requests return job status rather than duplicating usage.
- Audit requests accept up to ten DKIM selectors; per-domain DNS query counts and lookup time are bounded.
- Policy fetches pin a verified public IP for every redirect while preserving TLS hostname checks. Responses have a size cap.
- Metrics aggregate unmatched paths and unknown methods under fixed labels and cap the total number of route labels.

## 1.0.0 - 2026-07-01

### Added

- Vercel deployment lane with `API/index.py`, `vercel.json`, `.vercelignore`, and root `requirements.txt`.
- GitHub Actions workflows for Vercel preview deployments on pull requests and production deployments from `main`.
- Vercel deployment guide covering required secrets, environment variables, local commands, and production storage caveats.

### Improved

- Repository launch paths now cover Render, Docker/Kubernetes, and Vercel.
- Vercel function defaults use `/tmp` for preview-safe SQLite and export archives while documenting the managed-storage upgrade path.
- Product metadata now identifies the Vercel-ready release as version `1.0.0`.

## 0.9.0 - 2026-07-01

### Added

- Queue-backed audit jobs with create, list, get, manual-run, and long-poll wait endpoints.
- S3-style audit-history export objects with JSON/CSV archive creation, listing, and authenticated downloads.
- Due-monitor runner for cron, worker, or Lambda-style scheduled monitor execution.
- RPC command endpoint at `POST /v1/rpc` for health, metrics, providers, synchronous audits, and queued audits.

### Improved

- API metadata now advertises audit jobs, exports, RPC, and due-monitor execution.
- Operations page now distinguishes implemented queue/object/RPC primitives from future cloud adapters.
- Staging and Kubernetes configs now include the object-store path for persistent export archives.

## 0.8.0 - 2026-06-30

### Added

- Remediation playbook models that turn saved audits into launch decisions, protocol coverage, and owner-ready tasks.
- Authenticated API endpoint for saved-audit playbooks at `GET /v1/audit-history/{audit_id}/playbook`.
- Dashboard playbook JSON endpoint at `GET /dashboard/audit-history/{audit_id}/playbook.json`.
- Customer playbook panel in the dashboard with protocol coverage, score summary, launch decision, and task owners.
- Live audit playbook guidance inside browser audit results.

### Improved

- Audit history rows now link directly to both raw JSON and playbook reports.
- Dashboard output now helps support teams communicate the next customer action instead of only listing technical findings.

## 0.7.0 - 2026-06-30

### Added

- Production operations pack covering Docker staging, Nginx proxying, Kubernetes manifests, CI, and container publishing.
- Runtime observability with request IDs, structured request/error logs, Prometheus-style `/metrics`, and JSON `/v1/metrics/summary`.
- Health streaming and polling surfaces through `/ws/health`, `/v1/health/short-poll`, and `/v1/health/long-poll`.
- Production readiness guide mapping Kubernetes, SQS/S3, CI/CD, encryption, firewalling, WebSockets, queues, caching, load balancing, RPC, polling, and partitioning decisions.

### Improved

- API metadata now advertises metrics, WebSocket health, and polling endpoints.
- Security policy now allows same-origin WebSocket health clients while keeping the defensive browser posture.
- Repository automation now runs Python checks and publishes a GHCR image for deployment branches.

## 0.6.0 - 2026-06-29

### Added

- Dashboard health insights that combine recent audit history, monitor status, and usage headroom.
- Action queue for failed or warning audits, unchecked monitors, and plan-capacity risk.
- Domains-to-watch rows that surface the customer senders worth revisiting first.

### Improved

- Dashboard now explains operational priority instead of only showing raw account data.
- Responsive dashboard styling now supports the new insight panel cleanly on narrow screens.

## 0.5.0 - 2026-06-28

### Added

- Lovable-inspired visual refresh for the landing page and dashboard.
- Landing-page operations strip that highlights monitors, history exports, and batch reviews.
- Dashboard command strip for fast navigation between monitors, history, API keys, billing, and changelog.
- Monthly usage meter inside the dashboard account overview.

### Improved

- Reworked the color palette, typography, card radius, shadows, and buttons for a cleaner B2B SaaS feel.
- Reduced decorative background noise and made the interface more dashboard-oriented.

## 0.4.0 - 2026-06-27

### Added

- Account-level domain monitors for keeping customer senders on a watchlist.
- Monitor REST endpoints:
  - `POST /v1/monitors`
  - `GET /v1/monitors`
  - `POST /v1/monitors/{monitor_id}/run`
  - `DELETE /v1/monitors/{monitor_id}`
- Dashboard monitor controls for adding, refreshing, and removing watched domains.
- Monitor persistence for cadence, DKIM selectors, expected providers, last score, last status, and last checked time.

### Improved

- Monitor runs now consume normal audit usage and save results to audit history.
- API metadata now advertises the monitor surface.

## 0.3.0 - 2026-06-26

### Added

- Public `/changelog` page in the web app.
- Release-note cards on the landing page and inside the dashboard.
- Dashboard batch-audit workflow for reviewing multiple customer domains in one session.
- Saved-audit export paths for CSV downloads and per-audit JSON inspection.

### Improved

- API metadata now exposes changelog and latest-release details.
- Launch documentation now points readers to product release notes.
- Product messaging better explains how the API fits onboarding, support, and deliverability workflows.

## 0.2.0 - 2026-06-22

### Added

- Session-backed signup, login, logout, and dashboard flows.
- Account-level API key lifecycle management with one-time key reveal.
- Usage metering, saved audit history, support intake, and Stripe billing hooks.

### Security

- CSRF protection for session-backed actions.
- Hardened password handling and defensive response headers.

## 0.1.0 - 2026-04-28

### Added

- Core FastAPI service for MX, SPF, DKIM, DMARC, BIMI, MTA-STS, and TLS-RPT audits.
- Provider detection, weighted readiness scoring, and remediation guidance.
- Public demo endpoint, batch audit endpoint, CLI, and initial test coverage.
