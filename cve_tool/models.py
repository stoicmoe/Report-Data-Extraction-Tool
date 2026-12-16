from dataclasses import dataclass


@dataclass(frozen=True)
class CVERow:
    report_id: str
    vendor: str
    cve_id: str


@dataclass(frozen=True)
class ParsedReport:
    report_id: str
    issuance_date: str
    severity: str
    vendor: str
    title: str
    description: str
    affected_products: list[str]
    exploited_cves: list[str]
    exploited_text: str
    iocs: str
    references: list[str]
    affected_versions: list[str]
