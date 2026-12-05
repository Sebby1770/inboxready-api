from __future__ import annotations

from urllib.parse import urlencode

from inboxready_api.commerce import PLAN_LIMITS

HERO_METRICS = [
    {
        "value": "7",
        "label": "protocol checks in every audit",
    },
    {
        "value": "<5m",
        "label": "to embed in an onboarding flow",
    },
    {
        "value": "1 call",
        "label": "to explain what DNS teams need to fix",
    },
]

SIGNAL_STRIPS = [
    "SPF",
    "DKIM",
    "DMARC",
    "BIMI",
    "MTA-STS",
    "TLS-RPT",
    "Provider detection",
]

USE_CASES = [
    {
        "eyebrow": "Product onboarding",
        "title": "Turn domain verification into a confident setup flow.",
        "body": (
            "Instead of sending customers to a doc wall, call the API, show the "
            "score, and present exact DNS actions while they are still in your product."
        ),
        "points": [
            "Reduce setup tickets before they hit support",
            "Detect likely providers to tailor remediation copy",
            "Keep activation moving with machine-readable status",
        ],
    },
    {
        "eyebrow": "Support operations",
        "title": "Give support and success teams an audit they can trust.",
        "body": (
            "Frontline teams need one report that explains why mail is failing "
            "without escalating every issue to engineering."
        ),
        "points": [
            "Readable score and recommendations",
            "Clear pass, warn, fail, and info categories",
            "References to current sender guidance",
        ],
    },
    {
        "eyebrow": "Deliverability posture",
        "title": "Keep branded sending safe as customers scale up.",
        "body": (
            "Monitor the DNS layer before weak SPF, DMARC drift, or missing DKIM "
            "turn into sender reputation problems."
        ),
        "points": [
            "Catch weak or overly complex SPF",
            "Spot DMARC policies still stuck in monitoring mode",
            "Validate transport hardening like MTA-STS and TLS-RPT",
        ],
    },
]

FLOW_STEPS = [
    {
        "number": "01",
        "title": "Collect a root domain",
        "body": "Pass a customer domain and optional DKIM selectors from your setup wizard or admin panel.",
    },
    {
        "number": "02",
        "title": "Receive a structured posture report",
        "body": "InboxReady returns provider hints, check status, weighted score, and remediation guidance.",
    },
    {
        "number": "03",
        "title": "Drive product actions",
        "body": "Gate activation, show inline setup help, create support tasks, or re-check later for drift.",
    },
]

OPS_CAPABILITIES = [
    {
        "name": "Container staging",
        "status": "Implemented",
        "detail": (
            "Docker Compose runs the API behind Nginx with health checks, request IDs, "
            "caching, rate limits, and WebSocket upgrades."
        ),
    },
    {
        "name": "Vercel previews",
        "status": "Implemented",
        "detail": (
            "A Vercel Python Function adapter, routing config, dependency manifest, and "
            "GitHub workflows support preview and production deployments."
        ),
    },
    {
        "name": "CI/CD",
        "status": "Implemented",
        "detail": (
            "GitHub Actions compile the package, run tests, and publish a GHCR container "
            "image from release branches."
        ),
    },
    {
        "name": "Runtime metrics",
        "status": "Implemented",
        "detail": (
            "Prometheus and JSON endpoints report request volume, QPS, throughput, "
            "latency, availability, status codes, and recent errors."
        ),
    },
    {
        "name": "Kubernetes",
        "status": "Ready path",
        "detail": (
            "Manifests cover deployment, service, ingress, probes, secrets, config, "
            "and autoscaling once storage is externalized."
        ),
    },
    {
        "name": "Queues and object storage",
        "status": "Implemented",
        "detail": (
            "Audit jobs now run through a persisted queue abstraction, and audit-history "
            "exports are archived into a local S3-style object store."
        ),
    },
    {
        "name": "RPC and worker hooks",
        "status": "Implemented",
        "detail": (
            "RPC commands, long-poll job waits, manual job execution, and due-monitor runs "
            "create a clean path to Lambda, SQS, RabbitMQ, or Kafka later."
        ),
    },
    {
        "name": "Secure operations",
        "status": "Implemented",
        "detail": (
            "CSRF, secure hashing, defensive headers, Stripe signature checks, TLS-ready "
            "ingress, and no plain FTP by design."
        ),
    },
]

PRICING_TIERS = [
    {
        "name": "Starter", "price": "$49", "period": "/month", "audience": "For your first integration",
        "description": "Bring domain readiness into your product.",
        "features": ["2,500 audits each month", "60 audit units per minute", "All 7 protocol checks", "API keys, saved history and batch audits", "Revocable seven-day client report links"],
        "cta": "Start with Starter", "featured": False,
    },
    {
        "name": "Growth", "price": "$149", "period": "/month", "audience": "For growing products",
        "description": "Keep customer onboarding moving as you grow.",
        "features": ["15,000 audits each month", "180 audit units per minute", "All Starter capabilities", "Domain watchlists and remediation playbooks"],
        "cta": "Choose Growth", "featured": True,
    },
    {
        "name": "Pro", "price": "$399", "period": "/month", "audience": "For larger portfolios",
        "description": "Review domains across your customer base.",
        "features": ["75,000 audits each month", "600 audit units per minute", "All Growth capabilities", "Account audit exports and queued domain audits"],
        "cta": "Choose Pro", "featured": False,
    },
]

# Keep acquisition links and displayed limits tied to the enforced plan catalog.
for tier in PRICING_TIERS:
    plan = tier["name"].lower()
    tier["price"] = PLAN_LIMITS[plan].price_label
    tier["dashboard_url"] = "/dashboard?" + urlencode({"plan": plan}) + "#billing"
    tier["signup_url"] = "/signup?" + urlencode({"next": tier["dashboard_url"]})

PROTOCOL_DETAILS = [
    {"name": "MX", "title": "Can the domain receive mail?", "body": "Inspect mail routing records and detect the likely mailbox provider."},
    {"name": "SPF", "title": "Who is allowed to send?", "body": "Find the sending policy, flag missing records, and check for excessive DNS lookups."},
    {"name": "DKIM", "title": "Is the signing key published?", "body": "Check the selectors you provide for published DKIM keys. Selectors depend on your sending provider."},
    {"name": "DMARC", "title": "What happens when authentication fails?", "body": "Inspect the policy and flag monitoring-only configurations that need review before enforcement."},
    {"name": "BIMI", "title": "Is the brand record present?", "body": "Check for a BIMI record. A valid record alone does not guarantee that mailbox providers display your logo."},
    {"name": "MTA-STS", "title": "Is transport protection configured?", "body": "Inspect the MTA-STS record and published policy for receiving mail over TLS."},
    {"name": "TLS-RPT", "title": "Where do transport reports go?", "body": "Look for a TLS reporting record so delivery failures can be reported to the configured destination."},
]

FAQS = [
    {"question": "What can I do on the free plan?", "answer": "Create an account, get an API key, and run 100 domain audits each calendar month. You can also try the rate-limited public checker without signing up."},
    {"question": "Does a passing score guarantee inbox placement?", "answer": "No. InboxReady checks your domain's published email configuration. Content, reputation, consent, sending volume, and mailbox-provider decisions also affect delivery."},
    {"question": "Do I need to change my email provider?", "answer": "No. InboxReady reads public DNS records and applicable transport policies. Keep your current sending provider; use the results to identify configuration changes."},
    {"question": "How do audit limits work?", "answer": "A single-domain audit consumes one unit. A batch consumes one unit per domain. Monthly quotas reset on the first of the calendar month, and requests pause when your quota is exhausted. There are no automatic overage charges."},
    {"question": "Can InboxReady discover every DKIM selector?", "answer": "No. Supply the selectors from your email provider for meaningful DKIM checks. The API accepts multiple selectors and explains missing or unverified configuration."},
    {"question": "Can I cancel my subscription?", "answer": "Manage an active subscription through the billing portal in your dashboard. You can review payment details and available cancellation options there."},
]

CHANGELOG_ENTRIES = [
    {
        "version": "1.3.0", "date": "2026-11-16", "display_date": "November 16, 2026",
        "status": "Current release", "title": "One report, two ways to read it.",
        "summary": "Start with a plain-language action list, or go straight to the DNS evidence.",
        "highlights": [
            "Find routes for checking your own setup, helping a client, and integrating the API.",
            "See what a domain is before entering it; advanced signing and provider settings stay optional.",
            "Read a score alongside the real check counts, then share next steps or inspect individual records.",
        ],
        "impact": "People can work from the same findings without needing the same technical background.",
    },
    {
        "version": "1.2.0", "date": "2026-11-16", "display_date": "November 16, 2026",
        "status": "Customer reports", "title": "A report you can hand to a customer.",
        "summary": "Compare a domain with its previous saved check and take the next steps straight to the DNS owner.",
        "highlights": [
            "Explore a fictional, seven-protocol report without running a DNS check or signing up.",
            "Open a private report from the dashboard, inspect evidence, and see which protocol statuses changed.",
            "Copy a plain-text customer brief or print a concise PDF from your browser.",
            "Run signed-in batch audits with the dashboard's existing CSRF protection.",
        ],
        "impact": "Review a change without spending another audit or sending a customer raw JSON.",
    },
    {
        "version": "1.1.0",
        "date": "2026-11-13",
        "display_date": "November 13, 2026",
        "status": "Website redesign",
        "title": "A clearer path from your first check to your first integration.",
        "summary": "A redesigned website, simpler account setup, and clearer subscription controls.",
        "highlights": [
            "Try the domain checker from the homepage and explore all seven protocols.",
            "Find a plan using your expected audit volume, then carry it through signup.",
            "Copy API examples and keys, and follow a getting-started checklist in your dashboard.",
            "Use improved mobile navigation and accessible forms with reduced-motion support.",
            "Audit jobs run once; DNS work is bounded, and incomplete checkout configurations stay disabled.",
        ],
        "impact": "Understand what to check, what to fix, and how to integrate, with transparent plan limits.",
    },
    {
        "version": "1.0.0",
        "date": "2026-07-01",
        "display_date": "July 1, 2026",
        "status": "Deployment tooling",
        "title": "InboxReady is now Vercel-ready for preview and production deploys.",
        "summary": (
            "This release adds a Vercel deployment lane so the FastAPI product can ship "
            "preview URLs, production deploys, and GitHub-based release workflows."
        ),
        "highlights": [
            "Added a Vercel Python Function adapter at API/index.py.",
            "Added vercel.json routing, function duration config, deployment headers, and .vercelignore.",
            "Added root requirements.txt so Vercel can install the Python runtime dependencies.",
            "Added GitHub Actions workflows for Vercel preview and production deployments.",
        ],
        "impact": (
            "Best for demos, investor/customer previews, and a low-ops launch lane before "
            "the app needs durable managed storage behind the Vercel runtime."
        ),
    },
    {
        "version": "0.9.0",
        "date": "2026-07-01",
        "display_date": "July 1, 2026",
        "status": "Queue and RPC",
        "title": "InboxReady now has queue, archive, worker, and RPC surfaces.",
        "summary": (
            "This release turns more of the infrastructure checklist into usable product "
            "capabilities: async audit jobs, archived exports, scheduled monitor hooks, and RPC."
        ),
        "highlights": [
            "Added queue-backed audit jobs with create, list, get, run, and long-poll wait endpoints.",
            "Added S3-style audit-history export objects with JSON/CSV archive creation, listing, and download.",
            "Added due-monitor execution for cron or Lambda-style scheduled checks.",
            "Added /v1/rpc for health, metrics, providers, synchronous audits, and queued audits.",
        ],
        "impact": (
            "Best for customers that want InboxReady to fit worker queues, serverless jobs, "
            "internal RPC clients, and archive workflows without forcing a cloud migration yet."
        ),
    },
    {
        "version": "0.8.0",
        "date": "2026-06-30",
        "display_date": "June 30, 2026",
        "status": "Remediation playbooks",
        "title": "InboxReady now turns saved audits into customer-ready playbooks.",
        "summary": (
            "This release adds launch decisions, protocol coverage, and owner-ready remediation "
            "tasks so teams can move from raw DNS findings to clear customer action plans."
        ),
        "highlights": [
            "Added remediation playbook models and saved-audit playbook endpoints for API and dashboard users.",
            "Added dashboard customer playbooks with launch decisions, protocol coverage, score cards, and task owners.",
            "Added live audit playbook guidance so demos immediately show what to do next.",
            "Added playbook links beside saved audit history rows for faster support handoff.",
        ],
        "impact": (
            "Best for customer support, success, and onboarding teams that need audit output "
            "to become a clear customer-facing checklist."
        ),
    },
    {
        "version": "0.7.0",
        "date": "2026-06-30",
        "display_date": "June 30, 2026",
        "status": "Operations layer",
        "title": "InboxReady now has a real production operations layer.",
        "summary": (
            "This release adds deployable infrastructure assets and live runtime signals so "
            "teams can stage, monitor, and scale the API with less guesswork."
        ),
        "highlights": [
            "Added request IDs, structured access/error logs, QPS, throughput, latency, and availability metrics.",
            "Added Prometheus-style /metrics, JSON /v1/metrics/summary, WebSocket health, and polling endpoints.",
            "Added Docker Compose staging, Nginx proxy/cache/rate-limit config, and Kubernetes manifests.",
            "Added GitHub Actions for CI and GHCR container publishing.",
        ],
        "impact": (
            "Best for turning the MVP into something an early B2B buyer can evaluate as an "
            "operated API product, not just a local demo."
        ),
    },
    {
        "version": "0.6.0",
        "date": "2026-06-29",
        "display_date": "June 29, 2026",
        "status": "Health insights",
        "title": "InboxReady now turns dashboard activity into operator priorities.",
        "summary": (
            "This release adds a health insight layer that summarizes recent audits, monitor "
            "coverage, attention domains, and usage headroom inside the dashboard."
        ),
        "highlights": [
            "Added dashboard health insights that combine usage, audit history, and monitor state.",
            "Added an action queue for failed audits, unchecked monitors, and plan-capacity risk.",
            "Added domains-to-watch rows that help operators spot the accounts worth revisiting.",
            "Added responsive styling for the new insight panel across desktop and mobile layouts.",
        ],
        "impact": (
            "Best for support and customer-success teams that need InboxReady to recommend "
            "the next operational move, not just display raw audit results."
        ),
    },
    {
        "version": "0.5.0",
        "date": "2026-06-28",
        "display_date": "June 28, 2026",
        "status": "Visual refresh",
        "title": "InboxReady got a sharper Lovable-inspired product interface.",
        "summary": (
            "This release refreshes the visual system so the product feels more like a "
            "credible SaaS console for operators, support teams, and API buyers."
        ),
        "highlights": [
            "Reworked the palette, shadows, radii, and typography for a cleaner B2B SaaS feel.",
            "Added a landing-page operations strip for monitors, exports, and batch reviews.",
            "Added a dashboard command strip for faster navigation between core operator workflows.",
            "Added a monthly usage meter that makes plan consumption easier to scan.",
        ],
        "impact": (
            "Best for first impressions, demos, and buyers who need the dashboard to feel "
            "trustworthy before they wire InboxReady into customer onboarding."
        ),
    },
    {
        "version": "0.4.0",
        "date": "2026-06-27",
        "display_date": "June 27, 2026",
        "status": "Domain monitors",
        "title": "InboxReady now tracks domains instead of only auditing them once.",
        "summary": (
            "This release adds account-level domain monitors so teams can keep important "
            "customer senders on a watchlist and refresh their readiness when needed."
        ),
        "highlights": [
            "Added monitor create, list, run, and delete endpoints for API customers.",
            "Added dashboard monitor forms with last score, status, checked time, and run-now controls.",
            "Persisted monitor cadence, selectors, expected providers, and latest audit metadata in SQLite.",
            "Connected monitor runs to the existing usage meter and saved audit history.",
        ],
        "impact": (
            "Best for support and success teams that need repeatable follow-up on customer "
            "domains instead of one-off DNS checks."
        ),
    },
    {
        "version": "0.3.0",
        "date": "2026-06-26",
        "display_date": "June 26, 2026",
        "status": "History exports",
        "title": "InboxReady now feels maintained like a product, not a hidden backend.",
        "summary": (
            "This release turns saved audits and product updates into visible operating surfaces "
            "while extending the account workflow for multi-domain reviews."
        ),
        "highlights": [
            "Added a public changelog page, dashboard release card, and landing-page shipping notes.",
            "Extended the dashboard with authenticated batch audits for customer portfolios and shared usage enforcement.",
            "Added CSV export and saved-audit JSON views so teams can inspect or move audit history downstream.",
            "Expanded launch documentation and API metadata so prospects can understand the product state quickly.",
        ],
        "impact": (
            "Best for design partners, support leads, and buyers who want proof that the product is "
            "shipping and getting safer over time."
        ),
    },
    {
        "version": "0.2.0",
        "date": "2026-06-22",
        "display_date": "June 22, 2026",
        "status": "Launch surface",
        "title": "The API grew a real SaaS shell around the audit engine.",
        "summary": (
            "InboxReady moved beyond a single endpoint and added the customer-facing surfaces "
            "needed for onboarding, support, billing, and trust."
        ),
        "highlights": [
            "Added signup, login, session-backed dashboard access, and one-time API key reveal flows.",
            "Introduced usage metering, saved audit history, Stripe hooks, and support/legal pages.",
            "Hardened session security with CSRF protection, secure password handling, and defensive headers.",
        ],
        "impact": (
            "Best for early paying customers who need more than a raw API response before they can deploy."
        ),
    },
    {
        "version": "0.1.0",
        "date": "2026-04-28",
        "display_date": "April 28, 2026",
        "status": "Initial release",
        "title": "Core domain-readiness auditing shipped.",
        "summary": (
            "The initial release established the DNS audit engine and provider detection model "
            "for sender-domain onboarding."
        ),
        "highlights": [
            "Shipped MX, SPF, DMARC, DKIM, BIMI, MTA-STS, and TLS-RPT checks.",
            "Added provider fingerprinting, weighted scoring, and remediation recommendations.",
            "Exposed a clean FastAPI service with versioned endpoints and interactive docs.",
        ],
        "impact": "Best for proving the API wedge before layering on accounts and commercial workflows.",
    },
]

LATEST_CHANGELOG = CHANGELOG_ENTRIES[0]

ROADMAP_ITEMS = [
    {
        "title": "Automated schedule execution",
        "body": (
            "Run stored weekly and monthly monitors without a manual button press, then surface "
            "fresh warnings before support tickets arrive."
        ),
    },
    {
        "title": "Webhook alerts",
        "body": (
            "Push failed or regressed domain states into product workflows, ticketing systems, "
            "or internal ops channels."
        ),
    },
    {
        "title": "Team reporting",
        "body": (
            "Give customer success and deliverability teams shared visibility into accounts, "
            "portfolio trends, and repeated remediation patterns."
        ),
    },
]

SAMPLE_CURL = """curl -X POST https://api.inboxready.dev/v1/audits/email-domain \\
  -H "Authorization: Bearer $INBOXREADY_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{
    "domain": "customer-example.com",
    "selectors": ["google", "selector1"],
    "expected_providers": ["Google Workspace"]
  }'"""

SAMPLE_JS = """// Run on your server. Keep API keys private.
const response = await fetch("INBOXREADY_BASE_URL/v1/audits/email-domain", {
  method: "POST",
  headers: {
    "Authorization": `Bearer ${process.env.INBOXREADY_API_KEY}`,
    "Content-Type": "application/json"
  },
  body: JSON.stringify({
    domain: "customer-example.com",
    selectors: ["google", "selector1"]
  })
});

if (!response.ok) throw new Error(await response.text());
const audit = await response.json();
console.log(audit.score, audit.recommendations);"""
