"""Stripe Checkout, the Billing Portal, and signed webhooks.

Talks to Stripe's REST API directly over HTTPS, so there is no SDK to pin.
The webhook is the only thing that changes an account's plan: a redirect back
from Checkout proves nothing, a signed event from Stripe does.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from inboxready_api.saas import store
from inboxready_api.saas.plans import PAID_PLANS, get_plan
from inboxready_api.settings import Settings, get_settings

logger = logging.getLogger("inboxready_api.billing")

STRIPE_API = "https://api.stripe.com/v1"
ACTIVE_STATUSES = frozenset({"active", "trialing", "past_due"})


class BillingNotConfigured(Exception):
    pass


class BillingProviderError(Exception):
    pass


class WebhookSignatureError(Exception):
    pass


def plan_for_price(settings: Settings, price_id: str | None) -> str:
    for plan, configured in settings.stripe_prices.items():
        if price_id and hmac.compare_digest(price_id, configured):
            return plan
    return "free"


def _post(settings: Settings, path: str, data: dict[str, str], *, idempotency_key: str) -> dict[str, Any]:
    try:
        with httpx.Client(timeout=15.0) as client:
            response = client.post(
                f"{STRIPE_API}{path}",
                data=data,
                headers={
                    "Authorization": f"Bearer {settings.stripe_secret_key}",
                    "Idempotency-Key": idempotency_key,
                    "Stripe-Version": "2024-06-20",
                },
            )
    except httpx.HTTPError as exc:
        raise BillingProviderError("Could not reach Stripe.") from exc
    if response.status_code >= 400:
        logger.error("stripe error path=%s status=%s", path, response.status_code)
        raise BillingProviderError("Stripe rejected the request.")
    return response.json()


def create_checkout_url(account: store.Account, plan: str, origin: str) -> str:
    settings = get_settings()
    if not settings.billing_enabled:
        raise BillingNotConfigured("Billing is not configured on this deployment.")
    if plan not in PAID_PLANS:
        raise BillingNotConfigured("Choose a paid plan.")
    price = settings.stripe_prices.get(plan)
    if not price:
        raise BillingNotConfigured(f"No Stripe price is configured for the {plan} plan.")

    data = {
        "mode": "subscription",
        "line_items[0][price]": price,
        "line_items[0][quantity]": "1",
        "client_reference_id": account.id,
        "allow_promotion_codes": "true",
        "billing_address_collection": "auto",
        "success_url": f"{origin}/dashboard/billing?checkout=success",
        "cancel_url": f"{origin}/dashboard/billing?checkout=cancelled",
        "metadata[account_id]": account.id,
        "metadata[plan]": plan,
        "subscription_data[metadata][account_id]": account.id,
        "subscription_data[metadata][plan]": plan,
    }
    if account.stripe_customer_id:
        data["customer"] = account.stripe_customer_id
    else:
        data["customer_email"] = account.email
    # Same account + plan within the same ten minutes reuses one session.
    bucket = int(time.time() // 600)
    session = _post(settings, "/checkout/sessions", data, idempotency_key=f"co-{account.id}-{plan}-{bucket}")
    url = session.get("url")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise BillingProviderError("Stripe did not return a Checkout URL.")
    return url


def create_portal_url(account: store.Account, origin: str) -> str:
    settings = get_settings()
    if not settings.billing_enabled:
        raise BillingNotConfigured("Billing is not configured on this deployment.")
    if not account.stripe_customer_id:
        raise BillingNotConfigured("There is no subscription to manage yet.")
    session = _post(
        settings,
        "/billing_portal/sessions",
        {"customer": account.stripe_customer_id, "return_url": f"{origin}/dashboard/billing"},
        idempotency_key=f"portal-{account.id}-{int(time.time() // 60)}",
    )
    url = session.get("url")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise BillingProviderError("Stripe did not return a portal URL.")
    return url


def verify_signature(payload: bytes, header: str | None, secret: str, *, tolerance: int = 300) -> None:
    if not secret:
        raise BillingNotConfigured("Stripe webhook secret is not configured.")
    if not header:
        raise WebhookSignatureError("Missing Stripe-Signature header.")
    timestamps: list[str] = []
    signatures: list[str] = []
    for item in header.split(","):
        key, _, value = item.strip().partition("=")
        if key == "t":
            timestamps.append(value)
        elif key == "v1":
            signatures.append(value)
    if not timestamps or not signatures:
        raise WebhookSignatureError("Malformed Stripe-Signature header.")
    try:
        timestamp = int(timestamps[0])
    except ValueError as exc:
        raise WebhookSignatureError("Malformed Stripe-Signature timestamp.") from exc
    if abs(time.time() - timestamp) > tolerance:
        raise WebhookSignatureError("Stripe signature timestamp is outside the tolerance window.")
    signed = str(timestamp).encode("ascii") + b"." + payload
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, candidate) for candidate in signatures):
        raise WebhookSignatureError("Stripe signature does not match.")


def handle_webhook(payload: bytes, signature_header: str | None) -> dict[str, str]:
    settings = get_settings()
    verify_signature(payload, signature_header, settings.stripe_webhook_secret)
    try:
        event = json.loads(payload)
    except ValueError as exc:
        raise WebhookSignatureError("Webhook body is not JSON.") from exc

    event_id = str(event.get("id") or "")
    event_type = str(event.get("type") or "")
    obj = (event.get("data") or {}).get("object") or {}
    if not event_id:
        return {"received": "true", "ignored": "no-id"}
    if not store.claim_stripe_event(event_id, event_type):
        return {"received": "true", "duplicate": "true"}

    try:
        if event_type == "checkout.session.completed":
            _checkout_completed(obj)
        elif event_type in {
            "customer.subscription.created",
            "customer.subscription.updated",
            "customer.subscription.deleted",
        }:
            _subscription_changed(settings, obj, deleted=event_type.endswith(".deleted"))
        elif event_type == "invoice.payment_failed":
            account = _account_for(obj)
            if account:
                store.record_event(account.id, "billing.payment_failed")
    except Exception:
        # Let Stripe retry: forget the event id so the retry is processed.
        store.release_stripe_event(event_id)
        raise
    return {"received": "true"}


def _account_for(obj: dict[str, Any]) -> store.Account | None:
    metadata = obj.get("metadata") or {}
    account_id = metadata.get("account_id") or obj.get("client_reference_id")
    if isinstance(account_id, str) and account_id:
        account = store.get_account(account_id)
        if account:
            return account
    customer = obj.get("customer")
    if isinstance(customer, str) and customer:
        return store.get_account_by_customer(customer)
    return None


def _checkout_completed(obj: dict[str, Any]) -> None:
    account = _account_for(obj)
    if account is None:
        logger.warning("checkout.session.completed for unknown account")
        return
    customer = obj.get("customer")
    if isinstance(customer, str) and customer:
        store.set_customer_id(account.id, customer)
    plan = (obj.get("metadata") or {}).get("plan")
    if obj.get("payment_status") in {"paid", "no_payment_required"} and plan in PAID_PLANS:
        subscription = obj.get("subscription") if isinstance(obj.get("subscription"), str) else None
        store.update_billing(
            account.id,
            plan=plan,
            customer_id=customer if isinstance(customer, str) else None,
            subscription_id=subscription,
            status="active",
        )
        store.reschedule_account_domains(account.id, get_plan(plan).check_interval_hours)


def _subscription_changed(settings: Settings, obj: dict[str, Any], *, deleted: bool) -> None:
    account = _account_for(obj)
    if account is None:
        logger.warning("subscription event for unknown account")
        return
    status = obj.get("status") if isinstance(obj.get("status"), str) else None
    items = ((obj.get("items") or {}).get("data")) or []
    price_id = ((items[0] or {}).get("price") or {}).get("id") if items else None
    active = (status in ACTIVE_STATUSES) and not deleted
    plan = plan_for_price(settings, price_id) if active else "free"
    period_end = obj.get("current_period_end")
    if not isinstance(period_end, int) and items:
        period_end = (items[0] or {}).get("current_period_end")
    period_end_iso = (
        datetime.fromtimestamp(period_end, UTC).isoformat(timespec="seconds")
        if isinstance(period_end, int)
        else None
    )
    customer = obj.get("customer")
    store.update_billing(
        account.id,
        plan=plan,
        customer_id=customer if isinstance(customer, str) else None,
        subscription_id=None if deleted else (obj.get("id") if isinstance(obj.get("id"), str) else None),
        status="canceled" if deleted else status,
        current_period_end=period_end_iso,
    )
    store.reschedule_account_domains(account.id, get_plan(plan).check_interval_hours)
