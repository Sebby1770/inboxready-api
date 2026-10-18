"""The plan catalogue: what each tier costs and what it unlocks.

This is the single source of truth. The pricing page, the dashboard meters,
the API quota checks, the scheduler cadence, and Stripe price mapping all read
from :data:`PLANS`, so changing a limit here changes it everywhere at once.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

PlanKey = Literal["free", "starter", "growth", "pro"]


@dataclass(frozen=True)
class Plan:
    key: PlanKey
    name: str
    price_monthly: int
    tagline: str
    #: Domains that can be monitored at once.
    domains: int
    #: Hours between scheduled re-checks of every monitored domain.
    check_interval_hours: int
    #: Metered audits per calendar month through the REST API.
    api_audits_per_month: int
    #: Burst limit for API-key traffic.
    api_rate_per_minute: int
    #: DMARC aggregate report files that can be analysed per month.
    dmarc_files_per_month: int
    #: Days of check history retained.
    history_days: int
    webhook_alerts: bool
    featured: bool = False

    @property
    def paid(self) -> bool:
        return self.price_monthly > 0

    @property
    def price_label(self) -> str:
        return "$0" if not self.price_monthly else f"${self.price_monthly}"

    @property
    def cadence_label(self) -> str:
        if self.check_interval_hours == 1:
            return "Hourly checks"
        if self.check_interval_hours == 24:
            return "Daily checks"
        return f"Checks every {self.check_interval_hours} hours"

    def features(self) -> list[str]:
        domains = "1 domain" if self.domains == 1 else f"{self.domains:,} monitored domains"
        items = [
            domains,
            self.cadence_label,
            "Email alerts when a record breaks",
            f"{self.dmarc_files_per_month:,} DMARC report files analysed / month",
            f"{self.api_audits_per_month:,} API audits / month",
            f"{self.history_days} days of history",
        ]
        if self.webhook_alerts:
            items.append("Signed webhook alerts")
        return items


PLANS: dict[PlanKey, Plan] = {
    "free": Plan(
        key="free",
        name="Free",
        price_monthly=0,
        tagline="Watch your own domain and learn what breaks.",
        domains=3,
        check_interval_hours=24,
        api_audits_per_month=100,
        api_rate_per_minute=10,
        dmarc_files_per_month=10,
        history_days=30,
        webhook_alerts=False,
    ),
    "starter": Plan(
        key="starter",
        name="Starter",
        price_monthly=29,
        tagline="For a business that cannot afford to land in spam.",
        domains=25,
        check_interval_hours=12,
        api_audits_per_month=2_500,
        api_rate_per_minute=30,
        dmarc_files_per_month=250,
        history_days=180,
        webhook_alerts=False,
    ),
    "growth": Plan(
        key="growth",
        name="Growth",
        price_monthly=99,
        tagline="For agencies and SaaS teams onboarding customer domains.",
        domains=100,
        check_interval_hours=4,
        api_audits_per_month=15_000,
        api_rate_per_minute=120,
        dmarc_files_per_month=2_500,
        history_days=365,
        webhook_alerts=True,
        featured=True,
    ),
    "pro": Plan(
        key="pro",
        name="Pro",
        price_monthly=299,
        tagline="For platforms and MSPs running email at scale.",
        domains=500,
        check_interval_hours=1,
        api_audits_per_month=75_000,
        api_rate_per_minute=600,
        dmarc_files_per_month=20_000,
        history_days=730,
        webhook_alerts=True,
    ),
}

PAID_PLANS: tuple[PlanKey, ...] = ("starter", "growth", "pro")


def get_plan(key: str | None) -> Plan:
    """Unknown or missing plan keys fall back to Free, never to a paid tier."""
    return PLANS.get((key or "").strip().lower(), PLANS["free"])  # type: ignore[arg-type]


def is_paid_plan(key: str | None) -> bool:
    return (key or "").strip().lower() in PAID_PLANS


def plan_cards() -> list[dict[str, object]]:
    """Pricing-page and structured-data view of the catalogue."""
    return [
        {
            "key": plan.key,
            "name": plan.name,
            "price": plan.price_label,
            "period": "/month" if plan.paid else " forever",
            "description": plan.tagline,
            "features": plan.features(),
            "featured": plan.featured,
            "cta": "Start free" if not plan.paid else f"Choose {plan.name}",
            "href": f"/signup?plan={plan.key}",
        }
        for plan in PLANS.values()
    ]
