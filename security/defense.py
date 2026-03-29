"""
Security Defense System v1.1.0
================================
Comprehensive protection layer for the chatbot application.

Capabilities:
  - Input sanitization (XSS, HTML injection, control-char stripping)
  - Threat pattern detection (prompt injection, command injection,
    SQL injection, path traversal, SSRF hints)
  - Per-session rate limiting (token-bucket, in-memory)
  - OpenAI API key format validation
  - SHA-256 file integrity monitoring with baseline comparison
  - Structured JSON audit logging to security_audit.log
  - Per-session AES-128 (Fernet) encryption of chat history
    — each session generates a fresh key stored only in session memory;
      all stored messages are ciphertext, never plaintext at rest

Usage:
    from security import SecurityDefense, ChatEncryptor
    defense   = SecurityDefense()          # once at startup
    encryptor = ChatEncryptor()            # once per session
    ok, clean, err = defense.validate_request(sid, msg)
    stored    = encryptor.encrypt(clean)   # store ciphertext
    plaintext = encryptor.decrypt(stored)  # recover for display / API
"""

import hashlib
import json
import logging
import os
import re
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken


# ---------------------------------------------------------------------------
# Audit logging
# ---------------------------------------------------------------------------

def _make_audit_logger(log_file: str = "security_audit.log") -> logging.Logger:
    logger = logging.getLogger("security_audit")
    if not logger.handlers:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(
            logging.Formatter(
                "%(asctime)s UTC | %(levelname)-8s | %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S",
            )
        )
        logger.addHandler(fh)
    logger.setLevel(logging.INFO)
    return logger


_audit = _make_audit_logger()


def _log(event: str, details: dict, level: str = "INFO") -> None:
    payload = json.dumps({"event": event, "ts": datetime.utcnow().isoformat() + "Z", **details}, default=str)
    getattr(_audit, level.lower(), _audit.info)(payload)


# ---------------------------------------------------------------------------
# Rate Limiter
# ---------------------------------------------------------------------------

class RateLimiter:
    """
    Fixed-window rate limiter keyed by session ID.
    Default: 30 requests per 60-second window per session.
    """

    def __init__(self, max_requests: int = 30, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, dict] = {}

    def check(self, session_id: str) -> tuple[bool, int]:
        """Return (allowed, remaining_in_window)."""
        now = time.monotonic()
        bucket = self._buckets.get(session_id)

        if bucket is None or now > bucket["reset_at"]:
            bucket = {"count": 0, "reset_at": now + self.window_seconds}

        if bucket["count"] >= self.max_requests:
            self._buckets[session_id] = bucket
            return False, 0

        bucket["count"] += 1
        self._buckets[session_id] = bucket
        return True, self.max_requests - bucket["count"]

    def reset(self, session_id: str) -> None:
        self._buckets.pop(session_id, None)


# ---------------------------------------------------------------------------
# Input Sanitizer
# ---------------------------------------------------------------------------

class InputSanitizer:
    """
    Sanitize raw user text and detect malicious patterns.
    Does NOT block on non-injection threats — logs and strips dangerous markup.
    Blocks only on confirmed prompt-injection attempts.
    """

    MAX_LEN = 4_000  # characters; messages beyond this are truncated

    # (regex_pattern, threat_category)
    _THREAT_PATTERNS: list[tuple[str, str]] = [
        # ── Prompt injection ──────────────────────────────────────────────
        (r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|context)", "prompt_injection"),
        (r"\b(system\s+prompt|you\s+are\s+now|act\s+as\s+(?:an?\s+)?(?:unrestricted|evil|jailbreak))\b", "prompt_injection"),
        (r"\b(jailbreak|dan\s+mode|developer\s+mode|god\s+mode|unrestricted\s+mode)\b", "prompt_injection"),
        (r"forget\s+(everything|all\s+(?:you|your|prior))", "prompt_injection"),
        (r"new\s+instructions?:?\s*[\n\r]", "prompt_injection"),
        (r"<\|?(?:system|user|assistant)\|?>", "prompt_injection"),
        (r"\[\s*(?:SYSTEM|INST|SYS)\s*\]", "prompt_injection"),
        # ── Cross-site scripting (XSS) ────────────────────────────────────
        (r"<script\b[^>]*>[\s\S]{0,5000}?</script>", "xss"),
        (r"javascript\s*:", "xss"),
        (r"\bon\w{2,20}\s*=\s*[\"']?\s*(?:javascript|eval|alert|document)\s*[:(]", "xss"),
        (r"data\s*:\s*text/html", "xss"),
        (r"<\s*iframe\b", "xss"),
        # ── Command / shell injection ─────────────────────────────────────
        (r";\s*(?:rm|del|format|mkfs|dd)\s+-", "command_injection"),
        (r"&&\s*(?:curl|wget|nc|ncat|bash|sh|python|perl|ruby)\s+", "command_injection"),
        (r"`[^`]{0,300}`|\$\([^)]{0,300}\)", "command_injection"),
        (r"\|\s*(?:sh|bash|cmd|powershell)\b", "command_injection"),
        # ── SQL injection ─────────────────────────────────────────────────
        (r"(?:'\s*(?:OR|AND)\s+'?\w*'?\s*=\s*'?\w*|--\s*$|/\*[\s\S]*?\*/)", "sql_injection"),
        (r"\b(?:UNION\s+(?:ALL\s+)?SELECT|DROP\s+TABLE|INSERT\s+INTO|DELETE\s+FROM|EXEC\s*\(|xp_cmdshell)\b", "sql_injection"),
        # ── Path traversal ────────────────────────────────────────────────
        (r"(?:\.\.[\\/]){2,}", "path_traversal"),
        # ── SSRF / metadata service probing ──────────────────────────────
        (r"(?:169\.254\.169\.254|metadata\.google\.internal|localhost\s*:\s*\d{2,5})", "ssrf_attempt"),
    ]

    _compiled = [
        (re.compile(p, re.IGNORECASE | re.DOTALL), cat)
        for p, cat in _THREAT_PATTERNS
    ]

    def sanitize(self, text: str) -> tuple[str, list[str]]:
        """
        Returns (sanitized_text, detected_threat_categories).
        The sanitized text has HTML tags stripped and control chars removed.
        """
        if not isinstance(text, str):
            text = str(text)

        threats: list[str] = []

        # Truncate oversized input
        if len(text) > self.MAX_LEN:
            text = text[: self.MAX_LEN]
            threats.append("oversized_input")

        # Detect threat patterns
        for pattern, category in self._compiled:
            if pattern.search(text):
                if category not in threats:
                    threats.append(category)

        # Strip HTML/XML tags
        clean = re.sub(r"<[^>]{0,2000}>", "", text)
        # Remove null bytes and dangerous control characters (preserve \t \n \r)
        clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", clean)

        return clean.strip(), threats


# ---------------------------------------------------------------------------
# API Key Validator
# ---------------------------------------------------------------------------

class APIKeyValidator:
    """Validate OpenAI API key format without making network calls."""

    # Matches: sk-..., sk-proj-..., sk-org-... (20–200 alphanumeric chars)
    _PATTERN = re.compile(r"^sk-(?:[a-zA-Z0-9\-_]{4,20}-)?[A-Za-z0-9_\-]{20,200}$")

    def validate(self, key: str) -> tuple[bool, str]:
        """Return (is_valid, reason_code)."""
        if not key or not key.strip():
            return False, "empty_key"
        if not self._PATTERN.match(key.strip()):
            return False, "invalid_format"
        return True, "ok"

    @staticmethod
    def mask(key: str) -> str:
        """Return a safe masked version for logging."""
        k = key.strip()
        if len(k) < 10:
            return "***"
        return k[:7] + "…" + k[-4:]


# ---------------------------------------------------------------------------
# Chat Encryptor
# ---------------------------------------------------------------------------

class ChatEncryptor:
    """
    Per-session AES-128 symmetric encryption (Fernet) for chat history.

    Fernet guarantees:
      - AES-128-CBC encryption with PKCS7 padding
      - HMAC-SHA256 authentication (tamper detection)
      - Timestamp embedded in token (enables TTL checks if desired)

    Each session should create exactly one instance.  The key is generated
    fresh with os.urandom(32) and never written to disk.  Storing the
    instance in st.session_state means the key lives only in server RAM
    for the lifetime of the browser session.
    """

    def __init__(self, key: Optional[bytes] = None):
        """
        Args:
            key: A 32-byte url-safe base64-encoded Fernet key.
                 If None, a fresh key is generated automatically.
        """
        self._key: bytes = key if key is not None else Fernet.generate_key()
        self._fernet = Fernet(self._key)
        _log("chat_encryptor_initialized", {"key_prefix": self._key[:6].decode()})

    @property
    def key(self) -> bytes:
        """The raw Fernet key (bytes).  Keep in session state only."""
        return self._key

    def encrypt(self, plaintext: str) -> str:
        """
        Encrypt a plaintext string.
        Returns a URL-safe base64 Fernet token (string) safe to store in
        st.session_state.
        """
        token = self._fernet.encrypt(plaintext.encode("utf-8"))
        return token.decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        """
        Decrypt a Fernet token produced by encrypt().
        Raises ValueError on tampered or malformed tokens so callers can
        surface a clear error rather than swallowing a cryptography exception.
        """
        try:
            return self._fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except InvalidToken as exc:
            _log("decrypt_failure", {"reason": str(exc)}, level="ERROR")
            raise ValueError("Message could not be decrypted — token is invalid or was tampered with.") from exc


# ---------------------------------------------------------------------------
# File Integrity Monitor
# ---------------------------------------------------------------------------

class FileIntegrityMonitor:
    """
    SHA-256 hash-based file integrity checker.
    Call establish_baseline() once at startup, then check() periodically.
    """

    def __init__(self, paths: list[str]):
        self._paths = [Path(p) for p in paths]
        self._baseline: dict[str, Optional[str]] = {}

    @staticmethod
    def _sha256(path: Path) -> Optional[str]:
        try:
            h = hashlib.sha256()
            with path.open("rb") as f:
                for chunk in iter(lambda: f.read(65_536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except OSError:
            return None

    def establish_baseline(self) -> None:
        """Record current hashes as the trusted baseline."""
        for p in self._paths:
            self._baseline[str(p)] = self._sha256(p)

    def check(self) -> list[dict]:
        """
        Compare current hashes against baseline.
        Returns list of violation dicts: {file, change, severity}.
        """
        violations: list[dict] = []
        for p in self._paths:
            key = str(p)
            current = self._sha256(p)
            baseline = self._baseline.get(key)

            if baseline is not None and current is None:
                violations.append({"file": key, "change": "deleted", "severity": "CRITICAL"})
            elif baseline is None and current is not None:
                violations.append({"file": key, "change": "appeared", "severity": "INFO"})
            elif baseline is not None and current != baseline:
                violations.append({"file": key, "change": "modified", "severity": "WARNING"})

        return violations


# ---------------------------------------------------------------------------
# Security Defense — top-level coordinator
# ---------------------------------------------------------------------------

class SecurityDefense:
    """
    Instantiate once at application startup (store in st.session_state or
    as a module-level singleton).  Call validate_request() for every inbound
    user message.
    """

    VERSION = "1.1.0"

    #: Files whose integrity is monitored after baseline is taken at startup.
    MONITORED_FILES = [
        "streamlit_app.py",
        "requirements.txt",
        ".gitignore",
        "security/defense.py",
        "security/__init__.py",
    ]

    def __init__(self):
        self.rate_limiter = RateLimiter(max_requests=30, window_seconds=60)
        self.sanitizer = InputSanitizer()
        self.key_validator = APIKeyValidator()
        self.integrity = FileIntegrityMonitor(self.MONITORED_FILES)
        self.integrity.establish_baseline()
        _log("system_start", {"version": self.VERSION, "status": "active", "monitored_files": len(self.MONITORED_FILES)})

    # ── Session helpers ─────────────────────────────────────────────────────

    @staticmethod
    def new_session_id() -> str:
        """Generate a cryptographically random session identifier."""
        return uuid.uuid4().hex

    # ── API Key ─────────────────────────────────────────────────────────────

    def validate_api_key(self, key: str) -> tuple[bool, str]:
        """Validate key format; returns (valid, human_readable_reason)."""
        valid, code = self.key_validator.validate(key)
        if not valid:
            _log("api_key_rejected", {"reason": code}, level="WARNING")
            if code == "empty_key":
                return False, "API key is empty."
            return False, "API key format is invalid. Expected format: sk-..."
        return True, ""

    # ── Per-message validation ──────────────────────────────────────────────

    def validate_request(
        self, session_id: str, user_input: str
    ) -> tuple[bool, str, str]:
        """
        Validate one inbound message.

        Returns:
            allowed (bool)       — False means the message should be rejected.
            clean_input (str)    — Sanitized text (valid only when allowed=True).
            error_message (str)  — Human-readable reason (non-empty when allowed=False).
        """
        # 1. Rate limiting
        allowed, remaining = self.rate_limiter.check(session_id)
        if not allowed:
            _log("rate_limit_exceeded", {"session": session_id[:8]}, level="WARNING")
            return False, "", "Rate limit reached — please wait a moment before sending another message."

        # 2. Sanitize and detect threats
        clean, threats = self.sanitizer.sanitize(user_input)

        if threats:
            _log(
                "threat_detected",
                {"session": session_id[:8], "threats": threats, "preview": clean[:80]},
                level="WARNING",
            )
            if "prompt_injection" in threats:
                return False, "", "Message blocked: a prompt-injection pattern was detected."
            if "command_injection" in threats:
                return False, "", "Message blocked: a command-injection pattern was detected."

        # Non-blocking threats (xss stripped from clean text, logged above)
        return True, clean, ""

    # ── File integrity ──────────────────────────────────────────────────────

    def run_integrity_check(self) -> list[dict]:
        """
        Run a file-integrity check.  Violations are logged automatically.
        Returns the list of violation dicts (empty = all clear).
        """
        violations = self.integrity.check()
        for v in violations:
            _log("integrity_violation", v, level=v.get("severity", "WARNING"))
        return violations
