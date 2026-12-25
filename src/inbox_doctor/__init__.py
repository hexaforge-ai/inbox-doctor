"""inbox-doctor: Zero-dependency Gmail & Enterprise Email Deliverability Doctor."""

__version__ = "0.1.0"

from .dns_client import DNSClient, DoHDNSClient, MockDNSClient
from .dmarc_report import analyze_dmarc_report
from .domain_audit import Finding, audit_domain
from .eml_audit import audit_eml, fix_eml
from .planner import build_gmail_plan

__all__ = [
    "__version__",
    "DNSClient",
    "DoHDNSClient",
    "MockDNSClient",
    "Finding",
    "audit_domain",
    "audit_eml",
    "fix_eml",
    "analyze_dmarc_report",
    "build_gmail_plan",
]
