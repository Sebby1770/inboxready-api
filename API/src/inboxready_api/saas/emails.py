"""The emails InboxReady sends, as plain functions over plain data.

Every message has a text part (what most deliverability tools prefer to see)
and a small, escaped HTML part. Links are absolute, built from the configured
public origin.
"""

from __future__ import annotations

from html import escape
from typing import Any

from inboxready_api.saas.mailer import send_email
from inboxready_api.settings import get_settings

_STATUS_WORDS = {"pass": "passing", "warn": "needs attention", "fail": "failing", "info": "informational"}


def public_origin(request_base_url: str = "") -> str:
    configured = get_settings().site_base_url
    if configured:
        return configured
    if request_base_url:
        return request_base_url.rstrip("/")
    return "http://127.0.0.1:8000"


def _html(title: str, paragraphs: list[str], *, button: tuple[str, str] | None = None) -> str:
    body = "".join(f"<p style=\"margin:0 0 14px\">{p}</p>" for p in paragraphs)
    cta = ""
    if button:
        label, href = button
        cta = (
            f'<p style="margin:22px 0"><a href="{escape(href)}" '
            'style="background:#d95c43;color:#fff;padding:12px 18px;border-radius:999px;'
            f'text-decoration:none;font-weight:600">{escape(label)}</a></p>'
        )
    return (
        '<div style="font-family:Georgia,serif;color:#16243a;max-width:560px;margin:0 auto;padding:24px">'
        f'<h1 style="font-size:22px;margin:0 0 18px">{escape(title)}</h1>{body}{cta}'
        '<p style="color:#4d5d72;font-size:13px;margin-top:28px">InboxReady · email domain monitoring</p>'
        "</div>"
    )


def send_verification(email: str, token: str, origin: str) -> bool:
    link = f"{origin}/verify-email?token={token}"
    text = (
        "Confirm your email address for InboxReady.\n\n"
        f"Open this link to confirm it (valid for 48 hours):\n{link}\n\n"
        "Until you confirm, monitoring alerts are held back so they cannot be sent to "
        "an address that never asked for them.\n\n"
        "If you did not create an account, ignore this message."
    )
    html = _html(
        "Confirm your email",
        [
            "Confirm this address so InboxReady can send you monitoring alerts.",
            "The link is valid for 48 hours. If you did not create an account, ignore this message.",
        ],
        button=("Confirm email address", link),
    )
    return send_email(email, "Confirm your InboxReady email address", text, html)


def send_password_reset(email: str, token: str, origin: str) -> bool:
    link = f"{origin}/reset-password?token={token}"
    text = (
        "Someone asked to reset the password for this InboxReady account.\n\n"
        f"Choose a new password here (valid for 1 hour):\n{link}\n\n"
        "If that was not you, ignore this email — your password has not changed."
    )
    html = _html(
        "Reset your password",
        [
            "Someone asked to reset the password for this InboxReady account.",
            "The link is valid for one hour. If that was not you, ignore this email.",
        ],
        button=("Choose a new password", link),
    )
    return send_email(email, "Reset your InboxReady password", text, html)


def send_welcome(email: str, origin: str) -> bool:
    text = (
        "Welcome to InboxReady.\n\n"
        "Add the domains you send from and InboxReady will re-check SPF, DKIM, DMARC, "
        "MX, MTA-STS, TLS-RPT and BIMI on a schedule, and email you the moment one breaks.\n\n"
        f"Your dashboard: {origin}/dashboard\n"
    )
    html = _html(
        "Welcome to InboxReady",
        [
            "Add the domains you send from and InboxReady will re-check them on a schedule.",
            "You will hear from us the moment SPF, DKIM, DMARC or MX stops passing.",
        ],
        button=("Open your dashboard", f"{origin}/dashboard"),
    )
    return send_email(email, "Welcome to InboxReady", text, html)


def send_alert(
    email: str,
    *,
    domain: str,
    title: str,
    score: int,
    previous_score: int | None,
    changes: list[dict[str, Any]],
    link: str,
) -> bool:
    lines = []
    for change in changes:
        before = _STATUS_WORDS.get(str(change.get("before")), str(change.get("before") or "new"))
        after = _STATUS_WORDS.get(str(change.get("after")), str(change.get("after")))
        lines.append(f"- {change.get('label', change.get('check'))}: {before} → {after}. {change.get('summary', '')}")
    score_line = f"Score {previous_score} → {score}" if previous_score is not None else f"Score {score}"
    text = (
        f"{title}\n\n{score_line}\n\n" + "\n".join(lines) + f"\n\nSee the fix: {link}\n\n"
        "You receive this because alerts are on for this domain. Turn them off in its settings."
    )
    html = _html(
        title,
        [escape(score_line)]
        + [
            escape(
                f"{c.get('label', c.get('check'))}: "
                f"{_STATUS_WORDS.get(str(c.get('before')), str(c.get('before') or 'new'))} → "
                f"{_STATUS_WORDS.get(str(c.get('after')), str(c.get('after')))}. {c.get('summary', '')}"
            )
            for c in changes
        ],
        button=("See what changed and how to fix it", link),
    )
    return send_email(email, f"[InboxReady] {title}", text, html)
