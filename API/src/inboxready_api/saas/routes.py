"""Browser routes for accounts, the monitoring dashboard, and billing.

Conventions:

* every page renders through :func:`render_app`, which reuses the public
  site's layout and SEO head (always ``noindex``);
* every unsafe request goes through :func:`_csrf_failure` first;
* redirects carry a ``notice`` key, never free text, so a crafted link cannot
  inject a message into the page;
* every customer record is fetched through a ``store`` function scoped by
  ``account_id``.
"""

from __future__ import annotations

import json
import re
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from inboxready_api.saas import auth, billing, emails, monitoring, store
from inboxready_api.saas.crypto import PasswordPolicyError, validate_password
from inboxready_api.saas.plans import PAID_PLANS, PLANS, get_plan, plan_cards
from inboxready_api.services.dmarc_reports import (
    MAX_COMPRESSED_BYTES,
    ReportError,
    assess_readiness,
    parse_reports,
    summarize_reports,
)
from inboxready_api.services.webhook import UnsafeWebhookTarget, validate_webhook_target
from inboxready_api.settings import get_settings
from inboxready_api.validation import normalize_domain, normalize_selectors

router = APIRouter(include_in_schema=False)

_EMAIL = re.compile(r"^[^@\s<>\"']{1,64}@[A-Za-z0-9.-]{1,252}\.[A-Za-z]{2,63}$")

NOTICES: dict[str, tuple[str, str]] = {
    "welcome": ("success", "Your account is ready. Add the first domain you send email from."),
    "signed-out": ("info", "You are signed out."),
    "email-verified": ("success", "Email confirmed. Monitoring alerts will reach you."),
    "verification-sent": ("info", "We sent a new confirmation link. It is valid for 48 hours."),
    "verification-throttled": ("warning", "A confirmation email was sent recently. Check your inbox and spam folder."),
    "domain-added": ("success", "Domain added and checked. It will be re-checked automatically."),
    "domain-removed": ("info", "Domain removed. Its history has been deleted."),
    "domain-checked": ("success", "Fresh check complete."),
    "check-throttled": ("warning", "This domain was checked moments ago. Give it a minute."),
    "settings-saved": ("success", "Settings saved."),
    "password-changed": ("success", "Password changed. Other devices have been signed out."),
    "password-reset": ("success", "Password updated. You are signed in."),
    "key-revoked": ("info", "API key revoked. Requests using it now fail with 401."),
    "checkout-success": (
        "success",
        "Thanks — your payment went through. Your plan updates the moment Stripe confirms it.",
    ),
    "checkout-cancelled": ("info", "Checkout cancelled. Nothing was charged."),
    "billing-unavailable": ("warning", "Billing is not configured on this deployment yet."),
    "billing-error": ("danger", "We could not reach the payment provider. Try again in a minute."),
    "reset-invalid": ("danger", "That reset link is invalid or has expired. Request a new one."),
    "verify-invalid": ("danger", "That confirmation link is invalid or has expired."),
}


# ---------------------------------------------------------------------------
# Rendering helpers
# ---------------------------------------------------------------------------


def render_app(
    request: Request,
    template: str,
    *,
    title: str,
    extra: dict[str, Any] | None = None,
    status_code: int = 200,
    section: str = "",
) -> HTMLResponse:
    from inboxready_api.site.pages import Page
    from inboxready_api.site.router import render_page

    page = Page(
        path=request.url.path,
        template=template,
        title=title,
        description="InboxReady account area.",
        parent=None,
        noindex=True,
    )
    notice_key = request.query_params.get("notice", "")
    context: dict[str, Any] = {
        "notice": NOTICES.get(notice_key),
        "section": section,
        "plans": PLANS,
        "body_class": "app-page",
    }
    if extra:
        context.update(extra)
    response = render_page(request, page, extra=context, status_code=status_code)
    response.headers["Cache-Control"] = "no-store"
    auth.persist_anon_csrf(request, response)
    return response


def _redirect(path: str) -> RedirectResponse:
    return RedirectResponse(url=path, status_code=303)


def _login_redirect(request: Request) -> RedirectResponse:
    target = request.url.path
    if request.url.query:
        target += "?" + request.url.query
    return _redirect(f"/login?next={auth.safe_next(target)}")


def _csrf_failure(request: Request, token: str | None) -> HTMLResponse | None:
    try:
        auth.verify_csrf(request, token)
    except auth.CsrfError:
        return render_app(
            request,
            "account/message.html",
            title="Form expired",
            extra={
                "heading": "That form expired",
                "message": "For your security, forms expire. Go back, reload the page, and try again.",
                "action": ("Back to the dashboard", "/dashboard"),
            },
            status_code=403,
        )
    return None


def _origin(request: Request) -> str:
    return emails.public_origin(str(request.base_url))


def _signed_in(request: Request) -> store.Account | None:
    return auth.current_account(request)


# ---------------------------------------------------------------------------
# Sign up, sign in, sign out
# ---------------------------------------------------------------------------


@router.get("/signup", response_class=HTMLResponse)
def signup_page(request: Request, plan: str = "") -> Response:
    if _signed_in(request):
        return _redirect("/dashboard")
    settings = get_settings()
    return render_app(
        request,
        "account/signup.html",
        title="Create your account",
        extra={
            "selected_plan": plan if plan in PLANS else "free",
            "signup_enabled": settings.signup_enabled,
            "form": {},
        },
    )


@router.post("/signup", response_class=HTMLResponse)
def signup_submit(
    request: Request,
    email: str = Form(default=""),
    password: str = Form(default=""),
    name: str = Form(default=""),
    plan: str = Form(default="free"),
    accept_terms: str = Form(default=""),
    website: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    settings = get_settings()
    selected = plan if plan in PLANS else "free"
    form = {"email": email[:254], "name": name[:120]}

    def error(message: str, status: int = 400) -> HTMLResponse:
        return render_app(
            request,
            "account/signup.html",
            title="Create your account",
            extra={
                "selected_plan": selected,
                "signup_enabled": settings.signup_enabled,
                "form": form,
                "error": message,
            },
            status_code=status,
        )

    if not settings.signup_enabled:
        return error("Sign-ups are paused right now. Contact us and we will set you up.", 403)
    if website.strip():  # honeypot
        return _redirect("/signup")
    if not auth.throttle(auth.signup_ip_limiter, auth.client_ip(request), 10, 3600):
        return error("Too many sign-ups from this network. Try again in an hour.", 429)
    normalized = email.strip().lower()
    if len(normalized) > 254 or not _EMAIL.match(normalized):
        return error("Enter a valid email address.")
    try:
        validate_password(password, email=normalized)
    except PasswordPolicyError as exc:
        return error(f"Password: {exc}")
    if not accept_terms:
        return error("Please accept the terms and privacy policy to continue.")
    try:
        account = store.create_account(email=normalized, password=password, name=name)
    except store.DuplicateAccountError:
        return error("An account with that email already exists. Sign in instead, or reset your password.", 409)

    token = store.issue_token(account.id, "verify_email", ttl=timedelta(hours=48))
    emails.send_verification(account.email, token, _origin(request))

    if selected in PAID_PLANS:
        response = _redirect(f"/dashboard/billing?upgrade={selected}")
    else:
        response = _redirect("/dashboard?notice=welcome")
    auth.start_session(request, response, account)
    return response


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = "") -> Response:
    if _signed_in(request):
        return _redirect(auth.safe_next(next))
    return render_app(
        request,
        "account/login.html",
        title="Sign in",
        extra={"next": auth.safe_next(next), "form": {}},
    )


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    email: str = Form(default=""),
    password: str = Form(default=""),
    next: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    normalized = email.strip().lower()[:254]
    target = auth.safe_next(next)

    def error(message: str, status: int = 400) -> HTMLResponse:
        return render_app(
            request,
            "account/login.html",
            title="Sign in",
            extra={"next": target, "form": {"email": normalized}, "error": message},
            status_code=status,
        )

    ip_ok = auth.throttle(auth.login_ip_limiter, auth.client_ip(request), 30, 600)
    email_ok = auth.throttle(auth.login_email_limiter, normalized or "-", 10, 900)
    if not (ip_ok and email_ok):
        return error("Too many sign-in attempts. Wait a few minutes, or reset your password.", 429)
    account = store.authenticate(normalized, password)
    if account is None:
        return error("That email and password do not match an account.", 401)
    response = _redirect(target)
    auth.start_session(request, response, account)
    return response


@router.post("/logout")
def logout(request: Request, csrf_token: str = Form(default="")) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    response = _redirect("/login?notice=signed-out")
    auth.end_session(request, response)
    return response


# ---------------------------------------------------------------------------
# Password reset and email verification
# ---------------------------------------------------------------------------


@router.get("/forgot-password", response_class=HTMLResponse)
def forgot_page(request: Request) -> Response:
    return render_app(request, "account/forgot.html", title="Reset your password", extra={"sent": False})


@router.post("/forgot-password", response_class=HTMLResponse)
def forgot_submit(
    request: Request,
    email: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    normalized = email.strip().lower()[:254]
    allowed = auth.throttle(auth.email_send_limiter, f"ip:{auth.client_ip(request)}", 10, 3600)
    if allowed and _EMAIL.match(normalized):
        account = store.get_account_by_email(normalized)
        if account and store.recent_token_count(account.id, "reset_password", within=timedelta(hours=1)) < 3:
            token = store.issue_token(account.id, "reset_password", ttl=timedelta(hours=1))
            emails.send_password_reset(account.email, token, _origin(request))
    # Same answer whether or not the account exists.
    return render_app(request, "account/forgot.html", title="Check your email", extra={"sent": True})


@router.get("/reset-password", response_class=HTMLResponse)
def reset_page(request: Request, token: str = "") -> Response:
    account = store.peek_token(token, "reset_password")
    if account is None:
        return _redirect("/forgot-password?notice=reset-invalid")
    response = render_app(
        request, "account/reset.html", title="Choose a new password", extra={"token": token}
    )
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@router.post("/reset-password", response_class=HTMLResponse)
def reset_submit(
    request: Request,
    token: str = Form(default=""),
    password: str = Form(default=""),
    confirm: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = store.peek_token(token, "reset_password")
    if account is None:
        return _redirect("/forgot-password?notice=reset-invalid")

    def error(message: str) -> HTMLResponse:
        return render_app(
            request,
            "account/reset.html",
            title="Choose a new password",
            extra={"token": token, "error": message},
            status_code=400,
        )

    if password != confirm:
        return error("The two passwords do not match.")
    try:
        validate_password(password, email=account.email)
    except PasswordPolicyError as exc:
        return error(str(exc))
    consumed = store.consume_token(token, "reset_password")
    if consumed is None or consumed.id != account.id:
        return _redirect("/forgot-password?notice=reset-invalid")
    store.set_password(account.id, password)
    # Proving control of the inbox also verifies it.
    store.mark_email_verified(account.id)
    response = _redirect("/dashboard?notice=password-reset")
    auth.start_session(request, response, account)
    return response


@router.get("/verify-email")
def verify_email(request: Request, token: str = "") -> Response:
    account = store.consume_token(token, "verify_email")
    if account is None:
        return _redirect("/dashboard?notice=verify-invalid" if _signed_in(request) else "/login?notice=verify-invalid")
    store.mark_email_verified(account.id)
    emails.send_welcome(account.email, _origin(request))
    return _redirect("/dashboard?notice=email-verified" if _signed_in(request) else "/login?notice=email-verified")


@router.post("/verify-email/resend")
def resend_verification(request: Request, csrf_token: str = Form(default="")) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    if account.email_verified:
        return _redirect("/dashboard")
    if store.recent_token_count(account.id, "verify_email", within=timedelta(minutes=2)) >= 1 or (
        store.recent_token_count(account.id, "verify_email", within=timedelta(hours=1)) >= 4
    ):
        return _redirect("/dashboard?notice=verification-throttled")
    token = store.issue_token(account.id, "verify_email", ttl=timedelta(hours=48))
    emails.send_verification(account.email, token, _origin(request))
    return _redirect("/dashboard?notice=verification-sent")


# ---------------------------------------------------------------------------
# Dashboard: overview and domains
# ---------------------------------------------------------------------------


def _usage_meters(account: store.Account) -> list[dict[str, Any]]:
    plan = account.plan
    rows = [
        ("Monitored domains", store.count_domains(account.id), plan.domains),
        ("API audits this month", store.usage(account.id, "api_audits"), plan.api_audits_per_month),
        ("DMARC files this month", store.usage(account.id, "dmarc_files"), plan.dmarc_files_per_month),
    ]
    meters = []
    for label, used, limit in rows:
        percent = 0 if not limit else min(100, round(used * 100 / limit))
        meters.append({"label": label, "used": used, "limit": limit, "percent": percent})
    return meters


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request) -> Response:
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    domains = store.list_domains(account.id)
    return render_app(
        request,
        "dashboard/overview.html",
        title="Dashboard",
        section="overview",
        extra={
            "account": account,
            "domains": domains,
            "counts": _counts(domains),
            "average_score": _average(domains),
            "alerts": store.list_alerts(account.id, limit=8),
            "meters": _usage_meters(account),
            "at_domain_limit": len(domains) >= account.plan.domains,
            "form": {},
        },
    )


def _run_now(domain: store.Domain, trigger: str, origin: str) -> bool:
    claimed = store.claim_domain(domain.id)
    if claimed is None:
        return False
    monitoring.run_check(claimed, trigger=trigger, origin=origin)
    return True


@router.post("/dashboard/domains", response_class=HTMLResponse)
def add_domain(
    request: Request,
    domain: str = Form(default=""),
    label: str = Form(default=""),
    selectors: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)

    def error(message: str, status: int = 400) -> HTMLResponse:
        domains = store.list_domains(account.id)
        return render_app(
            request,
            "dashboard/overview.html",
            title="Dashboard",
            section="overview",
            extra={
                "account": account,
                "domains": domains,
                "counts": _counts(domains),
                "average_score": _average(domains),
                "alerts": store.list_alerts(account.id, limit=8),
                "meters": _usage_meters(account),
                "at_domain_limit": len(domains) >= account.plan.domains,
                "form": {"domain": domain[:253], "label": label[:80], "selectors": selectors[:300]},
                "form_error": message,
            },
            status_code=status,
        )

    try:
        normalized = normalize_domain(domain)
        selector_list = normalize_selectors(_split(selectors))
    except ValueError as exc:
        return error(str(exc))
    try:
        record = store.add_domain(account, domain=normalized, label=label, selectors=selector_list)
    except store.DuplicateDomainError as exc:
        return error(str(exc), 409)
    except store.PlanLimitError as exc:
        return error(f"{exc} Upgrade to monitor more.", 402)
    _run_now(record, "created", _origin(request))
    return _redirect(f"/dashboard/domains/{record.id}?notice=domain-added")


def _counts(domains: list[store.Domain]) -> dict[str, int]:
    counts = {"pass": 0, "warn": 0, "fail": 0, "pending": 0}
    for item in domains:
        counts[item.last_status if item.last_status in counts else "pending"] += 1
    return counts


def _average(domains: list[store.Domain]) -> int | None:
    scored = [d.last_score for d in domains if d.last_score is not None]
    return round(sum(scored) / len(scored)) if scored else None


def _split(value: str) -> list[str]:
    return [part.strip() for part in re.split(r"[,\s]+", value or "") if part.strip()]


def sparkline(checks: list[store.DomainCheck], *, width: int = 640, height: int = 140) -> dict[str, Any]:
    """Server-rendered SVG geometry for the score history (oldest → newest)."""
    ordered = list(reversed(checks))
    if not ordered:
        return {"points": "", "dots": [], "width": width, "height": height}
    pad = 12
    span_x = max(1, len(ordered) - 1)
    dots = []
    for index, check in enumerate(ordered):
        x = pad + (width - 2 * pad) * (index / span_x if len(ordered) > 1 else 0.5)
        y = pad + (height - 2 * pad) * (1 - check.score / 100)
        dots.append({"x": round(x, 1), "y": round(y, 1), "score": check.score, "at": check.checked_at, "status": check.overall_status})
    return {
        "points": " ".join(f"{d['x']},{d['y']}" for d in dots),
        "dots": dots,
        "width": width,
        "height": height,
    }


@router.get("/dashboard/domains/{domain_id}", response_class=HTMLResponse)
def domain_detail(request: Request, domain_id: str) -> Response:
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    domain = store.get_domain(account.id, domain_id)
    if domain is None:
        from inboxready_api.site.router import render_not_found

        return render_not_found(request)
    return _domain_page(request, account, domain)


def _domain_page(
    request: Request,
    account: store.Account,
    domain: store.Domain,
    *,
    settings_error: str = "",
    status: int = 200,
) -> HTMLResponse:
    checks = store.list_checks(account.id, domain.id, limit=120)
    return render_app(
        request,
        "dashboard/domain.html",
        title=domain.display_name,
        section="overview",
        extra={
            "account": account,
            "domain": domain,
            "result": domain.last_result,
            "check_labels": monitoring.CHECK_LABELS,
            "chart": sparkline(checks),
            "checks": checks[:12],
            "alerts": store.list_alerts(account.id, domain_id=domain.id, limit=10),
            "uploads": store.list_dmarc_uploads(account.id, domain_id=domain.id, limit=5),
            "webhook_allowed": account.plan.webhook_alerts,
            "settings_error": settings_error,
        },
        status_code=status,
    )


@router.post("/dashboard/domains/{domain_id}/check")
def check_domain_now(request: Request, domain_id: str, csrf_token: str = Form(default="")) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    domain = store.get_domain(account.id, domain_id)
    if domain is None:
        return _redirect("/dashboard")
    if not auth.throttle(auth.action_limiter, f"check:{domain.id}", 1, 30) or not auth.throttle(
        auth.action_limiter, f"check-account:{account.id}", 20, 3600
    ):
        return _redirect(f"/dashboard/domains/{domain.id}?notice=check-throttled")
    if not _run_now(domain, "manual", _origin(request)):
        return _redirect(f"/dashboard/domains/{domain.id}?notice=check-throttled")
    return _redirect(f"/dashboard/domains/{domain.id}?notice=domain-checked")


@router.post("/dashboard/domains/{domain_id}/settings", response_class=HTMLResponse)
def domain_settings(
    request: Request,
    domain_id: str,
    label: str = Form(default=""),
    selectors: str = Form(default=""),
    alert_email: str = Form(default=""),
    webhook_url: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    domain = store.get_domain(account.id, domain_id)
    if domain is None:
        return _redirect("/dashboard")

    def error(message: str) -> HTMLResponse:
        return _domain_page(request, account, domain, settings_error=message, status=400)

    try:
        selector_list = normalize_selectors(_split(selectors))
    except ValueError as exc:
        return error(str(exc))
    url = webhook_url.strip()
    if url:
        if not account.plan.webhook_alerts:
            return error("Webhook alerts are included on the Growth and Pro plans.")
        settings = get_settings()
        if not url.startswith("https://") and not settings.webhook_allow_private_hosts:
            return error("Webhook URLs must use https://.")
        if len(url) > 500:
            return error("That webhook URL is too long.")
        try:
            validate_webhook_target(url, allow_private_hosts=settings.webhook_allow_private_hosts)
        except UnsafeWebhookTarget as exc:
            return error(f"Webhook URL rejected: {exc}")
    store.update_domain_settings(
        account.id,
        domain.id,
        label=label,
        selectors=selector_list,
        alert_email=bool(alert_email),
        webhook_url=url,
    )
    return _redirect(f"/dashboard/domains/{domain.id}?notice=settings-saved#settings")


@router.post("/dashboard/domains/{domain_id}/delete")
def delete_domain(request: Request, domain_id: str, csrf_token: str = Form(default="")) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    store.delete_domain(account.id, domain_id)
    return _redirect("/dashboard?notice=domain-removed")


# ---------------------------------------------------------------------------
# DMARC aggregate reports
# ---------------------------------------------------------------------------

MAX_DASHBOARD_REPORT_FILES = 25
MAX_DASHBOARD_UPLOAD_BYTES = 32 * 1024 * 1024


def _dmarc_page(request: Request, account: store.Account, *, error: str = "", status: int = 200) -> HTMLResponse:
    return render_app(
        request,
        "dashboard/dmarc.html",
        title="DMARC reports",
        section="dmarc",
        extra={
            "account": account,
            "uploads": store.list_dmarc_uploads(account.id, limit=30),
            "domains": store.list_domains(account.id),
            "meters": _usage_meters(account),
            "upload_error": error,
        },
        status_code=status,
    )


@router.get("/dashboard/dmarc", response_class=HTMLResponse)
def dmarc_index(request: Request) -> Response:
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    return _dmarc_page(request, account)


@router.post("/dashboard/dmarc", response_class=HTMLResponse)
async def dmarc_upload(
    request: Request,
    files: list[UploadFile] = File(default_factory=list),
    csrf_token: str = Form(default=""),
) -> Response:
    failure = await run_in_threadpool(_csrf_failure, request, csrf_token)
    if failure:
        return failure
    account = await run_in_threadpool(_signed_in, request)
    if account is None:
        return _login_redirect(request)
    files = [f for f in files if f.filename]
    if not files:
        return await run_in_threadpool(_dmarc_page, request, account, error="Choose at least one report file.", status=400)
    if len(files) > MAX_DASHBOARD_REPORT_FILES:
        return await run_in_threadpool(
            _dmarc_page, request, account, error=f"Upload at most {MAX_DASHBOARD_REPORT_FILES} files at a time.", status=413
        )

    payloads: list[tuple[str, bytes]] = []
    total = 0
    for upload in files:
        data = await upload.read(MAX_COMPRESSED_BYTES + 1)
        await upload.close()
        total += len(data)
        if total > MAX_DASHBOARD_UPLOAD_BYTES:
            return await run_in_threadpool(_dmarc_page, request, account, error="That upload is too large.", status=413)
        payloads.append(((upload.filename or "report")[:200], data))

    def analyse() -> Response:
        try:
            store.consume_quota(account.id, "dmarc_files", len(payloads), account.plan.dmarc_files_per_month)
        except store.PlanLimitError as exc:
            return _dmarc_page(request, account, error=f"{exc} Upgrade for a larger allowance.", status=402)
        reports, errors = parse_reports(payloads)
        if not reports:
            return _dmarc_page(
                request, account, error=errors[0] if errors else "No readable reports were found.", status=422
            )
        try:
            summary = summarize_reports(reports)
        except ReportError as exc:
            return _dmarc_page(request, account, error=str(exc), status=422)
        readiness = assess_readiness(summary)
        policy_domain = summary.domains[0] if summary.domains else "unknown"
        domain_id = next(
            (d.id for d in store.list_domains(account.id) if d.domain == policy_domain), None
        )
        upload = store.save_dmarc_upload(
            account.id,
            domain_id=domain_id,
            policy_domain=policy_domain,
            summary=summary.model_dump(mode="json"),
            readiness=readiness.model_dump(mode="json"),
            reports=[r.metadata.model_dump(mode="json") for r in reports] + [{"error": e} for e in errors],
        )
        return _redirect(f"/dashboard/dmarc/{upload.id}")

    return await run_in_threadpool(analyse)


@router.get("/dashboard/dmarc/{upload_id}", response_class=HTMLResponse)
def dmarc_detail(request: Request, upload_id: str) -> Response:
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    upload = store.get_dmarc_upload(account.id, upload_id)
    if upload is None:
        from inboxready_api.site.router import render_not_found

        return render_not_found(request)
    return render_app(
        request,
        "dashboard/dmarc_detail.html",
        title=f"DMARC · {upload.policy_domain}",
        section="dmarc",
        extra={
            "account": account,
            "upload": upload,
            "summary": upload.result.get("summary", {}),
            "readiness": upload.result.get("readiness", {}),
            "reports": upload.result.get("reports", []),
        },
    )


# ---------------------------------------------------------------------------
# API keys
# ---------------------------------------------------------------------------


def _api_page(request: Request, account: store.Account, *, new_key: str = "", error: str = "", status: int = 200) -> HTMLResponse:
    return render_app(
        request,
        "dashboard/api.html",
        title="API keys",
        section="api",
        extra={
            "account": account,
            "keys": store.list_api_keys(account.id),
            "new_key": new_key,
            "key_error": error,
            "meters": _usage_meters(account),
            "origin": _origin(request),
        },
        status_code=status,
    )


@router.get("/dashboard/api", response_class=HTMLResponse)
def api_keys(request: Request) -> Response:
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    return _api_page(request, account)


@router.post("/dashboard/api/keys", response_class=HTMLResponse)
def create_key(request: Request, name: str = Form(default=""), csrf_token: str = Form(default="")) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    try:
        _key, raw = store.create_api_key(account.id, name)
    except store.PlanLimitError as exc:
        return _api_page(request, account, error=str(exc), status=400)
    return _api_page(request, account, new_key=raw)


@router.post("/dashboard/api/keys/{key_id}/revoke")
def revoke_key(request: Request, key_id: str, csrf_token: str = Form(default="")) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    store.revoke_api_key(account.id, key_id)
    return _redirect("/dashboard/api?notice=key-revoked")


# ---------------------------------------------------------------------------
# Billing
# ---------------------------------------------------------------------------


@router.get("/dashboard/billing", response_class=HTMLResponse)
def billing_page(request: Request, upgrade: str = "", checkout: str = "") -> Response:
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    settings = get_settings()
    notice = None
    if checkout == "success":
        notice = NOTICES["checkout-success"]
    elif checkout == "cancelled":
        notice = NOTICES["checkout-cancelled"]
    extra: dict[str, Any] = {
        "account": account,
        "billing_enabled": settings.billing_enabled,
        "purchasable": set(settings.stripe_prices),
        "highlight": upgrade if upgrade in PAID_PLANS else "",
        "meters": _usage_meters(account),
    }
    if notice:
        extra["notice"] = notice
    return render_app(request, "dashboard/billing.html", title="Plan and billing", section="billing", extra=extra)


@router.post("/dashboard/billing/checkout")
def billing_checkout(request: Request, plan: str = Form(default=""), csrf_token: str = Form(default="")) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    if account.plan_key == plan and account.subscription_status in billing.ACTIVE_STATUSES:
        return _redirect("/dashboard/billing")
    if account.stripe_subscription_id and account.subscription_status in billing.ACTIVE_STATUSES:
        # Plan changes on an existing subscription go through the portal so
        # Stripe handles proration; never start a second subscription.
        return billing_portal(request, csrf_token)
    try:
        url = billing.create_checkout_url(account, plan, _origin(request))
    except billing.BillingNotConfigured:
        return _redirect("/dashboard/billing?notice=billing-unavailable")
    except billing.BillingProviderError:
        return _redirect("/dashboard/billing?notice=billing-error")
    return RedirectResponse(url=url, status_code=303)


@router.post("/dashboard/billing/portal")
def billing_portal(request: Request, csrf_token: str = Form(default="")) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    try:
        url = billing.create_portal_url(account, _origin(request))
    except billing.BillingNotConfigured:
        return _redirect("/dashboard/billing?notice=billing-unavailable")
    except billing.BillingProviderError:
        return _redirect("/dashboard/billing?notice=billing-error")
    return RedirectResponse(url=url, status_code=303)


@router.post("/billing/webhook")
async def stripe_webhook(request: Request) -> Response:
    payload = await request.body()
    signature = request.headers.get("stripe-signature")
    try:
        result = await run_in_threadpool(billing.handle_webhook, payload, signature)
    except billing.BillingNotConfigured:
        return JSONResponse(status_code=503, content={"detail": "Webhook secret not configured."})
    except billing.WebhookSignatureError as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
    return JSONResponse(content=result)


# ---------------------------------------------------------------------------
# Account settings
# ---------------------------------------------------------------------------


def _settings_page(request: Request, account: store.Account, *, error: str = "", status: int = 200) -> HTMLResponse:
    return render_app(
        request,
        "dashboard/settings.html",
        title="Account settings",
        section="settings",
        extra={
            "account": account,
            "events": store.list_events(account.id, limit=12),
            "settings_error": error,
            "is_admin": auth.is_admin(account),
        },
        status_code=status,
    )


@router.get("/dashboard/settings", response_class=HTMLResponse)
def settings_page(request: Request) -> Response:
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    return _settings_page(request, account)


@router.post("/dashboard/settings/profile")
def settings_profile(
    request: Request,
    name: str = Form(default=""),
    alert_emails: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    store.update_profile(account.id, name=name, alert_emails_enabled=bool(alert_emails))
    return _redirect("/dashboard/settings?notice=settings-saved")


@router.post("/dashboard/settings/password", response_class=HTMLResponse)
def settings_password(
    request: Request,
    current: str = Form(default=""),
    password: str = Form(default=""),
    confirm: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    if not auth.throttle(auth.login_email_limiter, account.email, 10, 900):
        return _settings_page(request, account, error="Too many attempts. Wait a few minutes.", status=429)
    if store.authenticate(account.email, current) is None:
        return _settings_page(request, account, error="Your current password is not correct.", status=400)
    if password != confirm:
        return _settings_page(request, account, error="The new passwords do not match.", status=400)
    try:
        validate_password(password, email=account.email)
    except PasswordPolicyError as exc:
        return _settings_page(request, account, error=str(exc), status=400)
    store.set_password(account.id, password)
    response = _redirect("/dashboard/settings?notice=password-changed")
    auth.start_session(request, response, account)
    return response


@router.get("/dashboard/settings/export.json")
def settings_export(request: Request) -> Response:
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    return Response(
        content=json.dumps(store.export_account(account.id), indent=2),
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="inboxready-account.json"',
            "Cache-Control": "no-store",
        },
    )


@router.post("/dashboard/settings/delete", response_class=HTMLResponse)
def settings_delete(
    request: Request,
    password: str = Form(default=""),
    confirm_text: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    failure = _csrf_failure(request, csrf_token)
    if failure:
        return failure
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    if confirm_text.strip().upper() != "DELETE":
        return _settings_page(request, account, error='Type DELETE to confirm.', status=400)
    if store.authenticate(account.email, password) is None:
        return _settings_page(request, account, error="Your password is not correct.", status=400)
    if account.stripe_subscription_id and account.subscription_status in billing.ACTIVE_STATUSES:
        return _settings_page(
            request,
            account,
            error="Cancel your subscription from Plan and billing first, then delete the account.",
            status=409,
        )
    store.delete_account(account.id)
    response = _redirect("/?deleted=1")
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return response


@router.get("/dashboard/admin", response_class=HTMLResponse)
def admin_overview(request: Request) -> Response:
    account = _signed_in(request)
    if account is None:
        return _login_redirect(request)
    if not auth.is_admin(account):
        from inboxready_api.site.router import render_not_found

        return render_not_found(request)
    stats = store.account_stats()
    return render_app(
        request,
        "dashboard/admin.html",
        title="Operator overview",
        section="admin",
        extra={"account": account, "stats": stats, "plan_names": {k: p.name for k, p in PLANS.items()}},
    )


__all__ = ["router", "plan_cards", "get_plan"]
