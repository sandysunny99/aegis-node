"""
Aegis Node — Application Settings
Loaded once at startup via pydantic-settings.
"""

import ipaddress
import logging
import os
from pathlib import Path

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("aegis.config")

_ROOT_ENV = Path(__file__).resolve().parent.parent / ".env"
_LOCAL_ENV = Path(__file__).resolve().parent / ".env"


def _read_secret_file(name: str) -> str:
    """Read secret from Render / Docker secret files (/etc/secrets/<name> or /app/<name>)."""
    for p in (Path("/etc/secrets") / name, Path("/app") / name, Path(name)):
        try:
            if p.is_file():
                content = p.read_text(encoding="utf-8").strip()
                if content:
                    return content
        except Exception:
            pass
    return ""


def is_turnstile_test_key(key: str) -> bool:
    """Cloudflare's published dummy Turnstile keys (always pass/fail), e.g. 1x0000…AA."""
    key = (key or "").strip()
    return len(key) > 12 and key[0] in "123" and key[1:12] == "x0000000000"


def production_config_problems(cfg: "Settings") -> list[str]:
    """Return the reasons a configuration is unsafe to run with APP_ENV=production."""
    problems = []
    if "*" in cfg.allowed_origins:
        problems.append('ALLOWED_ORIGINS must list explicit origins, not "*"')
    if is_turnstile_test_key(cfg.cloudflare_turnstile_secret_key) or is_turnstile_test_key(
        cfg.cloudflare_turnstile_site_key
    ):
        problems.append("Cloudflare Turnstile test keys (1x00…/2x00…/3x00…) are not allowed")
    turnstile_on = bool(
        cfg.cloudflare_turnstile_secret_key.strip() and cfg.cloudflare_turnstile_site_key.strip()
    )
    if not cfg.api_key and not turnstile_on and not cfg.allow_public_uploads:
        problems.append(
            "set API_KEY or Cloudflare Turnstile keys, or ALLOW_PUBLIC_UPLOADS=true; write endpoints would be open"
        )
    if cfg.clamav_mock_mode:
        # Mock ClamAV answers "available, clean" for every file, so a production scan
        # could reach clean_verified with no signature scan at all (audit AUD-03).
        problems.append("CLAMAV_MOCK_MODE must be false: mock antivirus is for tests only")
    return problems


class Settings(BaseSettings):
    """All settings are read from the .env file or environment variables."""

    model_config = SettingsConfigDict(
        env_file=(_LOCAL_ENV, _ROOT_ENV, ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,  # validation errors must never echo secret values
    )

    # ─── Application ─────────────────────────────────────────────────────────
    app_env: str = "development"
    # Deployment profile reported by /health/detectors: "full" (ClamAV in the same
    # Compose stack or a reachable scan gateway) or "lite" (Render free tier, 512 MB;
    # ClamAV only through the remote gateway, otherwise reported as unavailable).
    aegis_profile: str = "full"
    app_host: str = "0.0.0.0"
    app_port: int = 8000
    # secret_key removed (A-004): was defined but never used anywhere in the app.
    # If sessions/JWT are added in future, wire a key here.
    allowed_origins: list[str] = ["*"]
    # Trusted reverse-proxy IPs or CIDR ranges (e.g. ["10.0.0.0/8", "127.0.0.1"]).
    # X-Forwarded-For is only trusted when the direct connecting host matches.
    # Wildcard "*" is NOT supported — explicit IPs/ranges only (A-005, A-015).
    trusted_proxies: list[str] = ["127.0.0.1", "::1"]

    # ─── API Key Guard (optional) ─────────────────────────────────────────────
    # If empty (default), write endpoints are open — suitable for local dev.
    # Set to a long random string in .env to protect upload/scan/remediate routes.
    # Clients must send:  X-API-Key: <value>
    api_key: str = ""

    # ─── Download Token Expiry ────────────────────────────────────────────────
    # How long a download token is valid after remediation (in minutes).
    # Default: 60 minutes (1 hour). Set to 0 to disable expiry.
    download_token_expiry_minutes: int = 60

    # ─── Supported File Extensions ─────────────────────────────────────────────
    allowed_extensions: set[str] = {".csv", ".parquet", ".json", ".jsonl", ".xlsx", ".txt"}

    # ─── AI Provider ─────────────────────────────────────────────────────────
    # Primary AI provider: gemini | groq | xai | ollama | none
    ai_provider: str = "groq"

    # ─── AI Fallback Chain ────────────────────────────────────────────────────
    # DEFAULT CHAIN: AI_PROVIDER=gemini → AI_FALLBACK_CHAIN=cloudflare → optional: ollama
    # OPTIONAL (not in default): groq, xai
    ai_fallback_chain: str = ""
    ai_optional_providers: str = "groq,ollama,xai"

    fallback_gemini_api_key: str = ""
    fallback_groq_api_key: str = ""
    fallback_xai_api_key: str = ""

    # ─── LLM (Google Gemini) ──────────────────────────────────────────────────
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"  # gemini-2.0-flash was shut down (Google model list, 27 Oct 2026)   # Fixed: was gemini-flash-latest (invalid)
    gemini_timeout_seconds: int = 30

    # ─── LLM (Groq Cloud — cloud inference; free tier availability is subject to current provider terms)
    groq_api_key: str = ""
    groq_model: str = "openai/gpt-oss-20b"
    groq_timeout_seconds: int = 20


    # ─── LLM (NVIDIA NIM) ─────────────────────────────────────────────────────
    nvidia_api_key: str = ""
    nvidia_model: str = "openai/gpt-oss-20b"
    nvidia_timeout_seconds: int = 60  # gpt-oss-20b on the hosted NIM endpoint often needs >30 s
    fallback_nvidia_api_key: str = ""

    # ─── LLM (Hugging Face) ───────────────────────────────────────────────────
    hf_token: str = ""
    hf_model: str = "Qwen/Qwen2.5-Coder-7B-Instruct"
    hf_timeout_seconds: int = 30
    fallback_hf_token: str = ""

    # ─── LLM (FreeLLMAPI - Terminal Gateway) ──────────────────────────────────
    freellmapi_enabled: bool = False
    freellmapi_base_url: str = "http://localhost:3001/v1"
    freellmapi_api_key: str = ""
    freellmapi_model: str = "auto"
    freellmapi_timeout_seconds: int = 30

    # ─── LLM (xAI / Grok — OpenAI-compatible API) ────────────────────────────
    xai_api_key: str = ""
    xai_model: str = "grok-4.3"  # grok-2-latest is no longer listed (docs.x.ai/docs/models, 27 Oct 2026)
    xai_timeout_seconds: int = 30

    # ─── LLM (Ollama — self-hosted local inference; no API key required) ───────
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1"
    ollama_timeout_seconds: int = 60

    # ─── LLM (Cloudflare Workers AI Free plan includes 10,000 neurons/day; usage beyond the free allocation requires Workers Paid billing)
    cloudflare_account_id: str = ""
    cloudflare_api_token: str = ""
    cloudflare_ai_model: str = "@cf/meta/llama-3.1-8b-instruct-fast"
    cloudflare_timeout_seconds: int = 30
    fallback_cloudflare_api_token: str = ""

    # ─── Cloudflare Turnstile Bot Protection (Optional) ──────────────────────
    cloudflare_turnstile_site_key: str = ""
    cloudflare_turnstile_secret_key: str = ""
    turnstile_allowed_hostnames: str = "aegis-node.onrender.com"
    # Owner opt-in for a public demo without bot protection (uploads stay rate-limited).
    allow_public_uploads: bool = False

    # ─── Scanner & Multi-Engine Detection ────────────────────────────────────
    av_provider: str = "clamav_rest"
    # Used only when AV_PROVIDER gives no result (e.g. the Oracle ClamAV gateway is down):
    # "metadefender" or empty for none. A fallback never turns an unreachable scan into clean.
    av_fallback_provider: str = ""
    # False when the deployment deliberately runs without a signature engine (Render:
    # MetaDefender hash lookup plus threat intelligence, no ClamAV server). A missing
    # antivirus result is then AV_SIGNATURE_SCAN_OFF instead of CLAMAV_UNAVAILABLE. It is
    # still a limitation: without a signature scan a dataset is never clean_verified.
    # Unset = decided by AV_PROVIDER: a signature engine (clamav*) is required, a
    # hash-lookup provider (metadefender) is not, so no dashboard change is needed.
    av_required: bool | None = None

    def signature_av_required(self) -> bool:
        if self.av_required is not None:
            return bool(self.av_required)
        return (self.av_provider or "").strip().lower().startswith("clamav")
    clamav_api_url: str = "http://localhost:3000"
    clamav_mock_mode: bool = False
    # Bearer token for the authenticated HTTPS ClamAV gateway on the owner's VM.
    # Leave empty for the in-network clamav-rest of the local Compose stack.
    clamav_api_token: str = ""
    metadefender_api_key: str = ""
    metadefender_base_url: str = "https://api.metadefender.com/v4"
    metadefender_timeout_seconds: int = 60
    max_upload_size_mb: int = 50
    enable_heuristics: bool = True  # Set ENABLE_HEURISTICS=false to disable Stage 0.5
    enable_yara: bool = True        # Set ENABLE_YARA=false to disable Stage 1.5
    enable_encoding_normalization: bool = True # Multi-encoding deobfuscation

    # ─── Threat Intelligence (External APIs) ──────────────────────────────────
    # Default OFF for privacy: lookups send hashes/URLs/IPs extracted from user
    # datasets to third parties, so each provider is opt-in via .env.
    enable_virustotal: bool = False
    virustotal_api_key: str | None = None
    virustotal_timeout_seconds: float = 5.0

    enable_urlhaus: bool = False
    urlhaus_auth_key: str | None = None
    urlhaus_timeout_seconds: float = 5.0

    enable_abuseipdb: bool = False
    abuseipdb_api_key: str | None = None
    abuseipdb_timeout_seconds: float = 5.0

    # Lookup-only providers approved 18 Oct 2026 (off by default). MalwareBazaar and
    # ThreatFox use the abuse.ch Auth-Key (falls back to URLHAUS_AUTH_KEY);
    # abuse.ch terms allow free use for not-for-profit purposes only.
    abusech_auth_key: str | None = None
    enable_malwarebazaar: bool = False
    enable_threatfox: bool = False
    enable_circl_hashlookup: bool = False
    # Added 27 Oct 2026, lookup-only and off by default. YARAify (abuse.ch key) gets the
    # file SHA-256 only, never the file. urlscan.io gets URLs found in the file and only
    # searches existing scans; it never submits a scan.
    enable_yaraify: bool = False
    enable_urlscan: bool = False
    urlscan_api_key: str | None = None
    # Hybrid Analysis (27 Oct 2026): GET /api/v2/overview/<sha256> only; never uploads or
    # submits a file for sandboxing.
    enable_hybrid_analysis: bool = False
    hybrid_analysis_api_key: str | None = None
    # AlienVault OTX (27 Oct 2026): reads indicator "general" records for the file
    # SHA-256 and extracted URLs; never creates pulses or submits files.
    enable_otx: bool = False
    otx_api_key: str | None = None
    threat_intel_timeout_seconds: float = 8.0

    enable_phishtank: bool = False
    enable_shodan: bool = False
    enable_hibp: bool = False
    enable_securitytrails: bool = False

    # 🪣 Cloudflare R2 Artifact Storage (Phase 8B)
    r2_enabled: bool = False
    r2_account_id: str = ""
    r2_bucket: str = ""
    r2_access_key_id: str = ""
    r2_secret_access_key: str = ""
    r2_endpoint_url: str = ""
    r2_region: str = "auto"

    # ☁️ Cloudflare AI Gateway (Phase 8A)
    ai_gateway_enabled: bool = False
    cloudflare_ai_gateway_id: str = ""
    cloudflare_ai_gateway_url: str = ""
    cloudflare_ai_gateway_log_payload: bool = False

    # 💾 Database
    # Empty → absolute SQLite path under DATA_DIR (R4: no longer depends on the CWD).
    database_url: str = ""
    data_dir: Path = _ROOT_ENV.parent / "data"

    @field_validator("data_dir", mode="before")
    @classmethod
    def resolve_data_dir(cls, value: str | Path) -> Path:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = _ROOT_ENV.parent / path
        return path.resolve()

    @field_validator("aegis_profile")
    @classmethod
    def validate_profile(cls, value: str) -> str:
        profile = (value or "").strip().lower()
        if profile not in ("lite", "full"):
            raise ValueError("AEGIS_PROFILE must be 'lite' or 'full'")
        return profile

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def parse_trusted_proxies(cls, v) -> list[str]:
        if isinstance(v, list):
            res = v
        elif isinstance(v, str):
            try:
                import json
                parsed = json.loads(v)
                if isinstance(parsed, list):
                    res = parsed
                else:
                    res = [v]
            except json.JSONDecodeError:
                res = [x.strip() for x in v.split(",") if x.strip()]
        else:
            raise ValueError("trusted_proxies must be a list or a comma-separated string")

        valid_proxies = []
        import ipaddress
        for proxy in res:
            if proxy == "*":
                raise ValueError("Wildcard '*' is intentionally NOT supported for trusted_proxies")
            try:
                if "/" in proxy:
                    ipaddress.ip_network(proxy, strict=False)
                else:
                    ipaddress.ip_address(proxy)
                valid_proxies.append(proxy)
            except ValueError as exc:
                raise ValueError(f"Invalid IP or CIDR network: {proxy}") from exc
        return valid_proxies

    def is_trusted_proxy(self, host: str) -> bool:
        """
        Check if `host` matches any entry in trusted_proxies.
        Supports exact IPs and CIDR network ranges (e.g. '10.0.0.0/8').
        Wildcard '*' is intentionally NOT supported (A-005).
        """
        try:
            host_addr = ipaddress.ip_address(host)
        except ValueError:
            return False  # not a valid IP — not trusted
        for entry in self.trusted_proxies:
            try:
                if "/" in entry:
                    if host_addr in ipaddress.ip_network(entry, strict=False):
                        return True
                else:
                    if host_addr == ipaddress.ip_address(entry):
                        return True
            except ValueError:
                continue
        return False

    @model_validator(mode="after")
    def validate_production_settings(self) -> "Settings":
        # Check Render / Docker Secret Files if environment variables are empty
        if not self.gemini_api_key:
            self.gemini_api_key = _read_secret_file("GEMINI_API_KEY")
        if not self.xai_api_key:
            self.xai_api_key = _read_secret_file("XAI_API_KEY")
        if not self.nvidia_api_key:
            self.nvidia_api_key = _read_secret_file("NVIDIA_API_KEY")
        if not self.hf_token:
            self.hf_token = _read_secret_file("HF_TOKEN")
        if not self.freellmapi_api_key:
            self.freellmapi_api_key = _read_secret_file("FREELLMAPI_API_KEY")
        if not self.fallback_nvidia_api_key:
            self.fallback_nvidia_api_key = _read_secret_file("FALLBACK_NVIDIA_API_KEY")
        if not self.fallback_hf_token:
            self.fallback_hf_token = _read_secret_file("FALLBACK_HF_TOKEN")
        if not self.groq_api_key:
            self.groq_api_key = _read_secret_file("GROQ_API_KEY")
        if not self.cloudflare_api_token:
            self.cloudflare_api_token = _read_secret_file("CLOUDFLARE_API_TOKEN")
        if not self.cloudflare_account_id:
            self.cloudflare_account_id = _read_secret_file("CLOUDFLARE_ACCOUNT_ID")
        if not self.cloudflare_turnstile_secret_key:
            self.cloudflare_turnstile_secret_key = _read_secret_file("CLOUDFLARE_TURNSTILE_SECRET_KEY")
        if not self.virustotal_api_key:
            self.virustotal_api_key = _read_secret_file("VIRUSTOTAL_API_KEY")
        if not self.urlhaus_auth_key:
            self.urlhaus_auth_key = _read_secret_file("URLHAUS_AUTH_KEY")
        if not self.abusech_auth_key:
            self.abusech_auth_key = _read_secret_file("ABUSECH_AUTH_KEY")
        # Names the owner used in the Render dashboard (27 Oct 2026).
        if not self.urlhaus_auth_key:
            self.urlhaus_auth_key = os.environ.get("URL_HAUS_KEY", "").strip() or None
        if not self.urlscan_api_key:
            self.urlscan_api_key = (
                os.environ.get("URLSCAN_KEY", "").strip()
                or _read_secret_file("URLSCAN_API_KEY")
                or None
            )
        if not self.abuseipdb_api_key:
            self.abuseipdb_api_key = _read_secret_file("ABUSEIPDB_API_KEY")
        if not self.api_key:
            self.api_key = _read_secret_file("API_KEY")
        if not self.clamav_api_token:
            self.clamav_api_token = _read_secret_file("CLAMAV_API_TOKEN")
        if not self.fallback_gemini_api_key:
            self.fallback_gemini_api_key = _read_secret_file("FALLBACK_GEMINI_API_KEY")
        if not self.fallback_xai_api_key:
            self.fallback_xai_api_key = _read_secret_file("FALLBACK_XAI_API_KEY")
        if not self.fallback_groq_api_key:
            self.fallback_groq_api_key = _read_secret_file("FALLBACK_GROQ_API_KEY")
        if not self.fallback_cloudflare_api_token:
            self.fallback_cloudflare_api_token = _read_secret_file("FALLBACK_CLOUDFLARE_API_TOKEN")

        # A key pasted with a trailing newline breaks the HTTP header it goes into (and
        # the error then quoted the key). Trim every secret-like setting.
        for name in type(self).model_fields:
            if name.endswith(("_key", "_token", "_secret", "_secret_key")):
                value = getattr(self, name)
                if isinstance(value, str) and value != value.strip():
                    setattr(self, name, value.strip())

        if not self.database_url.strip():
            self.database_url = "sqlite:///" + (Path(self.data_dir).resolve() / "aegis_node.db").as_posix()

        if self.app_env.lower() == "production":
            problems = production_config_problems(self)
            if problems:
                raise ValueError(
                    "Refusing to start with APP_ENV=production: " + "; ".join(problems)
                )
        elif not self.api_key and not bool(self.cloudflare_turnstile_secret_key) and self.app_env.lower() != "development":
            logger.warning("API_KEY and Turnstile are not configured - write endpoints are publicly accessible.")
        return self


# Singleton — import this from anywhere in the backend.
settings = Settings()







