from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator


class ScanCreateRequest(BaseModel):
    scope: str = Field(
        ...,
        description="Authorized host IP scope (127.0.0.1-6 or one of 127.0.0.1 .. 127.0.0.6)",
    )
    ports: str = Field(
        ...,
        description="Required comma-separated TCP ports or port profile from the rulebook",
    )
    authorization_confirmed: bool = Field(
        ...,
        description="Must explicitly confirm authorization to scan this scope",
    )
    started_by: Optional[str] = Field("admin", description="Operator name or service identifier")
    notes: Optional[str] = Field(None, description="Optional scan notes or description")
    is_sample: bool = Field(False, description="Tag as sample/demonstration data")
    simulation: bool = Field(False, description="Use deterministic Nmap host baseline when Nmap CLI is absent")

    @field_validator("authorization_confirmed")
    @classmethod
    def require_authorization(cls, v: bool) -> bool:
        if not v:
            raise ValueError("Scan refused: authorization_confirmed must be True before scanning.")
        return v

    @field_validator("scope")
    @classmethod
    def validate_scope_not_empty(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Scope cannot be empty.")
        return v.strip()

    @field_validator("ports")
    @classmethod
    def validate_ports_required(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("TCP ports selection is required and cannot be empty.")
        cleaned = v.strip()
        for part in cleaned.split(","):
            part = part.strip()
            if not part:
                raise ValueError("Invalid empty port entry in TCP ports list.")
            if "-" in part:
                a_s, b_s = part.split("-", 1)
                a, b = int(a_s), int(b_s)
                if a < 1 or b > 65535 or a > b:
                    raise ValueError(f"Port range '{part}' must be between 1 and 65535.")
            else:
                p = int(part)
                if p < 1 or p > 65535:
                    raise ValueError(f"Port '{p}' must be between 1 and 65535.")
        return cleaned


class ScanCreateResponse(BaseModel):
    scan_id: int
    status: str
    message: str


class ScanSummaryResponse(BaseModel):
    scan_id: int
    scope: str
    status: str
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    is_sample: bool = False
    hosts_found: int = 0
    hosts_reachable: int = 0
    hosts_checked: int = 0
    rules_applied: int = 0
    passed: int = 0
    failed: int = 0
    not_checked: int = 0
    error: int = 0
    failed_by_severity: Dict[str, int] = Field(
        default_factory=lambda: {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    )


class CveBadgeItem(BaseModel):
    cve_id: str
    title: Optional[str] = None
    cvss_score: Optional[float] = None
    project_severity: Optional[str] = None
    description: Optional[str] = None
    affected_software: Optional[str] = None
    fixed_in: Optional[str] = None
    source_url: Optional[str] = None
    remediation: Optional[str] = None


class HostComplianceResponse(BaseModel):
    ip: str
    hostname: Optional[str] = None
    is_reachable: bool
    winrm_status: str
    passed: int
    failed: int
    not_checked: int
    error: int
    evaluated: int
    compliance_pct: Optional[float] = None
    coverage_pct: Optional[float] = None


class HostDetailResponse(BaseModel):
    host: Dict[str, Any]
    ports: List[Dict[str, Any]]
    results: List[Dict[str, Any]]


class FindingResponse(BaseModel):
    ip: str
    hostname: Optional[str] = None
    rule_id: str
    title: str
    description: Optional[str] = None
    cis_reference: Optional[str] = None
    severity: str
    port: Optional[int] = None
    service_name: Optional[str] = None
    observed_value: Optional[str] = None
    expected_value: Optional[str] = None
    why_failed: str
    remediation: Optional[str] = None
    cves: List[CveBadgeItem] = Field(default_factory=list)


class RuleResponse(BaseModel):
    rule_id: str
    title: str
    description: Optional[str] = None
    cis_reference: Optional[str] = None
    default_severity: str
    port: Optional[int] = None
    port_spec: Optional[str] = None
    check_description: Optional[str] = None
    remediation: Optional[str] = None
    rule_version: str = "1"
    enabled: bool = True
    rule_source: str = "nmap_exposure"
    data_source: str = "nmap"
    mapped_cves: List[CveBadgeItem] = Field(default_factory=list)


class TopologyEdge(BaseModel):
    source: str = Field(..., alias="from")
    target: str = Field(..., alias="to")

    model_config = ConfigDict(populate_by_name=True)


class DashboardTopologyResponse(BaseModel):
    scan_id: Optional[int]
    nodes: List[Dict[str, Any]]
    edges: List[Dict[str, Any]]


class ScanLogItem(BaseModel):
    host_ip: Optional[str] = None
    level: str
    message: str
    logged_at: str


class HealthResponse(BaseModel):
    status: str
    app_version: str
    database_connected: bool
    database_path: str
    nmap_available: bool
    schema_version: int = 0
    total_scans: int = 0
    enabled_rules: int = 0
    server_time_utc: Optional[str] = None
