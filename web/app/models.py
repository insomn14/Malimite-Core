from pydantic import BaseModel
from typing import Optional


class ScanMeta(BaseModel):
    scan_id: str
    filename: str
    state: str          # queued | running | done | error
    created_at: str
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    exit_code: Optional[int] = None
    llm_enabled: bool = False
    llm_provider: str = "none"
    llm_mode: str = "summarize"
    llm_model: str = ""
    assessment_enabled: bool = True
    ios_engine: str = ""
    llm_concurrency: int = 0         # 0 = default (2 for Claude OAuth, 8 for an API key)
    max_enrich_functions: int = 0    # 0 = default (native engine: 1500; others: no cap)
    decompiler: str = "jadx"   # Android-only: "jadx" (default) or "asc" (Droid ASC)
    # Optional CI/CD provenance — set by pipeline clients (e.g. tools/malimite-ci) so a scan
    # started by automation is distinguishable in the web UI from one uploaded by a reviewer.
    # All three are free-form strings the caller supplies; None/absent means "not from a
    # recognized pipeline" (manual upload is the overwhelmingly common case and stays unset).
    ci_pipeline_url: Optional[str] = None
    ci_commit_sha: Optional[str] = None
    ci_triggered_by: Optional[str] = None


class ScanDetail(ScanMeta):
    bundle_id: Optional[str] = None
    bundle_executable: Optional[str] = None
    platform: Optional[str] = None
    is_swift: Optional[bool] = None
    is_universal: Optional[bool] = None
    architectures: Optional[list[str]] = None   # Android: the ABIs of the APK's lib/<abi>/ native libraries
    version_name: Optional[str] = None
    db_path: Optional[str] = None
    ipa_path: Optional[str] = None
    team_id: Optional[str] = None
    provisioning_profile: Optional[str] = None
    provisioning_expiry: Optional[str] = None
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    class_count: Optional[int] = None
    function_count: Optional[int] = None
    string_count: Optional[int] = None
    entry_point_count: Optional[int] = None
    llm_finding_count: Optional[int] = None
    vulnerability_counts: Optional[dict] = None
    has_sarif: bool = False
    has_html: bool = False
    # Set when report.html comes from a malimite-cli.jar older than this server's report template (see
    # scanner.report_warning): the report then silently lacks newer sections such as verdict overrides.
    report_warning: Optional[str] = None
    has_log: bool = False
    has_package: bool = False
    scan_mode: Optional[str] = None
    rules_not_evaluated: Optional[list] = None
    # True when the analyzer exited successfully but stored nothing at all (no classes, functions,
    # strings or entry points). Such a scan is not "clean", it is unusable — the UI must say so
    # instead of presenting an empty result set as a pass. Derived on read (see main.get_scan) so
    # it also applies to scans that finished before this field existed.
    empty_result: bool = False


class FunctionItem(BaseModel):
    function_name: str
    decompiled: Optional[str] = None


class FunctionPage(BaseModel):
    class_name: Optional[str]
    page: int
    size: int
    total: int
    items: list[FunctionItem]
    classes: list[str]


class StringItem(BaseModel):
    address: Optional[str]
    value: str
    segment: Optional[str]
    label: Optional[str]


class StringPage(BaseModel):
    items: list[StringItem]
    total: int
    page: int
    size: int
    pages: int


class ResourceItem(BaseModel):
    resource_id: str
    value: str
    type: str


class ResourcePage(BaseModel):
    items: list[ResourceItem]
    total: int
    page: int
    size: int
    pages: int
    type_counts: dict[str, int] = {}


class LlmFinding(BaseModel):
    function_name: str
    class_name: Optional[str]
    mode: str
    finding: str


class LlmFindingPage(BaseModel):
    items: list[LlmFinding]
    total: int
    page: int
    size: int
    pages: int
