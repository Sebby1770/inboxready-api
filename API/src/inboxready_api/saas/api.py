"""REST endpoints for account-key holders: usage and monitored domains."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from inboxready_api.saas import monitoring, store
from inboxready_api.security import require_api_access
from inboxready_api.validation import normalize_domain, normalize_selectors

router = APIRouter(prefix="/v1", tags=["account"])


def require_account(request: Request, _auth: str = Depends(require_api_access)) -> store.Account:
    account = getattr(request.state, "api_account", None)
    if account is None:
        raise HTTPException(
            status_code=401,
            detail="This endpoint needs an account API key (ir_live_…). Create one in your dashboard.",
        )
    return account


class MonitoredDomainCreate(BaseModel):
    domain: str = Field(min_length=1, max_length=2048)
    label: str = Field(default="", max_length=80)
    selectors: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("domain")
    @classmethod
    def canonical_domain(cls, value: str) -> str:
        return normalize_domain(value)

    @field_validator("selectors")
    @classmethod
    def canonical_selectors(cls, value: list[str]) -> list[str]:
        return normalize_selectors(value)


def domain_payload(domain: store.Domain) -> dict[str, Any]:
    return {
        "id": domain.id,
        "domain": domain.domain,
        "label": domain.label,
        "selectors": domain.selectors,
        "score": domain.last_score,
        "status": domain.last_status,
        "last_checked_at": domain.last_checked_at,
        "next_check_at": domain.next_check_at,
        "alert_email": domain.alert_email,
        "webhook_configured": bool(domain.webhook_url),
        "last_error": domain.last_error,
    }


@router.get("/account")
def account_overview(account: store.Account = Depends(require_account)) -> dict[str, Any]:
    plan = account.plan
    return {
        "email": account.email,
        "plan": plan.key,
        "subscription_status": account.subscription_status,
        "limits": {
            "domains": plan.domains,
            "api_audits_per_month": plan.api_audits_per_month,
            "dmarc_files_per_month": plan.dmarc_files_per_month,
            "api_rate_per_minute": plan.api_rate_per_minute,
            "check_interval_hours": plan.check_interval_hours,
        },
        "usage": {
            "period": store.current_period(),
            "domains": store.count_domains(account.id),
            "api_audits": store.usage(account.id, "api_audits"),
            "dmarc_files": store.usage(account.id, "dmarc_files"),
        },
    }


@router.get("/domains")
def list_monitored_domains(account: store.Account = Depends(require_account)) -> dict[str, Any]:
    domains = store.list_domains(account.id)
    return {"count": len(domains), "domains": [domain_payload(d) for d in domains]}


@router.post("/domains", status_code=201)
def add_monitored_domain(
    body: MonitoredDomainCreate,
    background_tasks: BackgroundTasks,
    account: store.Account = Depends(require_account),
) -> dict[str, Any]:
    try:
        domain = store.add_domain(account, domain=body.domain, label=body.label, selectors=body.selectors)
    except store.DuplicateDomainError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except store.PlanLimitError as exc:
        raise HTTPException(status_code=402, detail=str(exc)) from exc
    background_tasks.add_task(_first_check, domain.id)
    return domain_payload(domain)


@router.get("/domains/{domain_id}")
def get_monitored_domain(domain_id: str, account: store.Account = Depends(require_account)) -> dict[str, Any]:
    domain = store.get_domain(account.id, domain_id)
    if domain is None:
        raise HTTPException(status_code=404, detail="Domain not found.")
    payload = domain_payload(domain)
    payload["latest_audit"] = domain.last_result
    payload["history"] = [
        {"checked_at": c.checked_at, "score": c.score, "status": c.overall_status}
        for c in store.list_checks(account.id, domain.id, limit=90)
    ]
    return payload


@router.delete("/domains/{domain_id}", status_code=204)
def delete_monitored_domain(domain_id: str, account: store.Account = Depends(require_account)) -> None:
    if not store.delete_domain(account.id, domain_id):
        raise HTTPException(status_code=404, detail="Domain not found.")


def _first_check(domain_id: str) -> None:
    claimed = store.claim_domain(domain_id)
    if claimed is not None:
        monitoring.run_check(claimed, trigger="created")
