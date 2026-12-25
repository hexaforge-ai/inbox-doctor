"""Gmail bulk-sender threshold, Postmaster spam-rate, subdomain isolation & warmup planner."""

from __future__ import annotations

from typing import Any

BULK_THRESHOLD = 5000
BULK_WARN_THRESHOLD = 3500


def build_gmail_plan(
    domain: str,
    volumes: dict[str, int],
    spam_rate_pct: float = 0.0,
    warmup_days: int = 14,
) -> dict[str, Any]:
    """Aggregate daily volume across subdomains, assess risk, and output a warmup schedule."""
    clean_domain = domain.strip().lower().rstrip(".")
    if not clean_domain or "." not in clean_domain:
        raise ValueError(f"Invalid domain: {domain!r}")

    clean_volumes: dict[str, int] = {k.strip(): max(0, int(v)) for k, v in volumes.items()}
    total_daily = sum(clean_volumes.values())
    days = max(3, min(int(warmup_days), 60))

    if total_daily >= BULK_THRESHOLD:
        bulk_status = "bulk_sender_permanent"
        bulk_message = (
            f"Combined daily volume ({total_daily:,}) meets/exceeds Gmail's 5,000/day threshold. "
            "Bulk-sender requirements apply permanently across the primary domain and all subdomains."
        )
    elif total_daily >= BULK_WARN_THRESHOLD:
        bulk_status = "approaching_bulk_threshold"
        bulk_message = (
            f"Combined daily volume ({total_daily:,}) is approaching Gmail's 5,000/day bulk threshold. "
            "Prepare full bulk compliance (DMARC + 2048-bit DKIM + RFC 8058) now."
        )
    else:
        bulk_status = "under_bulk_threshold"
        bulk_message = (
            f"Combined daily volume ({total_daily:,}) is below 5,000/day, "
            "but SPF + DKIM + basic DMARC are still strongly recommended."
        )

    sr = float(spam_rate_pct)
    if sr >= 0.30:
        spam_band = "critical_penalty"
        spam_message = (
            f"Spam rate {sr:.2f}% >= 0.30% — Gmail delivery throttling/rejection risk! "
            "Pause cold/promo sends immediately and clean inactive lists."
        )
    elif sr >= 0.10:
        spam_band = "warning"
        spam_message = (
            f"Spam rate {sr:.2f}% is between 0.10% and 0.29% — above Google's safe ceiling. "
            "Suppress unengaged recipients and verify one-click unsubscribe."
        )
    else:
        spam_band = "safe"
        spam_message = f"Spam rate {sr:.2f}% is in Google's safe zone (< 0.10%)."

    checklist = [
        "Publish SPF (<= 10 DNS lookups) + 2048-bit DKIM + DMARC aligned with visible From: domain.",
        "Enable valid forward & reverse DNS (PTR) and TLS for outbound SMTP servers.",
        "Keep spam complaint rate < 0.10% in Google Postmaster Tools (never hit 0.30%).",
    ]
    if total_daily >= BULK_WARN_THRESHOLD:
        checklist.extend(
            [
                "Add RFC 8058 headers (`List-Unsubscribe` https:// + `List-Unsubscribe-Post: List-Unsubscribe=One-Click`) to all promotional mail.",
                "Honor unsubscribe requests within 2 days and keep a visible footer unsubscribe link.",
                "Track daily totals across ALL subdomains together — Google aggregates at the organizational domain level.",
            ]
        )

    isolation = [
        {
            "stream": "Transactional",
            "recommended_subdomain": f"tx.{clean_domain}",
            "purpose": "Password resets, receipts, 2FA — protect mission-critical inbox placement.",
        },
        {
            "stream": "Marketing / Newsletter",
            "recommended_subdomain": f"news.{clean_domain}",
            "purpose": "Bulk campaigns with RFC 8058 one-click unsubscribe headers.",
        },
        {
            "stream": "Cold Outreach / Sales",
            "recommended_subdomain": f"outreach.{clean_domain}",
            "purpose": "Isolate bounce/complaint spikes from core customer email.",
        },
    ]

    # Smooth monotonic warmup ramp from ~5% of target (floor 50) up to target
    target = max(50, total_daily or 500)
    start_vol = max(25, min(target, int(round(target * 0.05))))
    schedule: list[dict[str, int]] = []
    if days == 1:
        schedule.append({"day": 1, "recommended_daily_limit": target})
    else:
        ratio = (target / max(1, start_vol)) ** (1.0 / (days - 1))
        prev = 0
        for d in range(1, days + 1):
            if d == days:
                val = target
            else:
                val = int(round(start_vol * (ratio ** (d - 1))))
                val = max(prev + (1 if target > prev else 0), min(target, val))
            schedule.append({"day": d, "recommended_daily_limit": val})
            prev = val

    return {
        "domain": clean_domain,
        "volumes": clean_volumes,
        "total_daily_volume": total_daily,
        "bulk_status": bulk_status,
        "bulk_message": bulk_message,
        "spam_rate_pct": sr,
        "spam_band": spam_band,
        "spam_message": spam_message,
        "subdomain_isolation": isolation,
        "checklist": checklist,
        "warmup_schedule": schedule,
    }
