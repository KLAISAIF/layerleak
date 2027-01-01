"""Secret detection: regex rules, high-entropy strings, sensitive filenames, and a
base64-decode pass (so secrets hidden behind a base64 layer are still caught)."""
from __future__ import annotations

import base64
import math
import re
from dataclasses import dataclass

# (rule id, severity, compiled regex). Patterns are intentionally conservative.
_RULES = [
    ("aws-access-key-id", "high", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("aws-secret-access-key", "high",
     re.compile(rb"(?i)aws_?secret_?access_?key\s*[=:]\s*['\"]?([A-Za-z0-9/+]{40})")),
    ("private-key-block", "critical",
     re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----")),
    ("stripe-secret-key", "high", re.compile(rb"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}\b")),
    ("google-api-key", "high", re.compile(rb"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("github-token", "high", re.compile(rb"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("slack-token", "high", re.compile(rb"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("jwt", "medium", re.compile(rb"\beyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\b")),
    ("generic-assigned-secret", "medium",
     re.compile(rb"(?i)\b(?:password|passwd|secret|api[_-]?key|token|access[_-]?key)\b"
                rb"\s*[=:]\s*['\"]([^'\"\s]{6,})['\"]")),
    # UPPERCASE env-style names only (API_KEY=, DB_PASSWORD=), so camelCase config
    # keys like openssl's `keyUsage=` don't trip it.
    ("env-secret-line", "medium",
     re.compile(rb"(?m)^(?:[A-Z][A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|KEY|PASSWD)[A-Z0-9_]*)=(.+)$")),
]

# Filenames that are sensitive by their very presence in an image layer.
_SENSITIVE_NAMES = re.compile(
    r"(?i)(^|/)("
    r"\.env(\..+)?|"
    r"id_(rsa|dsa|ecdsa|ed25519)|.*\.pem|.*\.key|.*\.pfx|.*\.p12|"
    r"\.npmrc|\.pypirc|\.netrc|\.git-credentials|"
    r"credentials|secrets?\.(ya?ml|json|txt)|"
    r"\.dockercfg|\.docker/config\.json|id_rsa.*"
    r")$"
)

ENTROPY_MIN = 4.3          # bits/char; ~random base64/hex blobs score ~4.5-6
ENTROPY_MIN_LEN = 24


@dataclass
class Finding:
    rule: str
    severity: str
    snippet: str          # redacted / shortened evidence
    decoded: str = ""     # set when the match came via base64 decoding


def _shannon(s: bytes) -> float:
    if not s:
        return 0.0
    counts = {}
    for b in s:
        counts[b] = counts.get(b, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _redact(b: bytes, keep: int = 4) -> str:
    try:
        s = b.decode("utf-8", "replace")
    except Exception:
        s = repr(b)
    s = s.strip()
    if len(s) <= keep * 2:
        return s[:keep] + "…"
    return f"{s[:keep]}…{s[-keep:]} (len {len(s)})"


_B64_RUN = re.compile(rb"[A-Za-z0-9+/]{16,}={0,2}")


def _scan_bytes(data: bytes):
    found = []
    for rule, sev, rx in _RULES:
        for m in rx.finditer(data):
            ev = m.group(m.lastindex) if m.lastindex else m.group(0)
            found.append(Finding(rule, sev, _redact(ev)))
    # base64 pass: decode long base64 runs and re-scan + flag printable secrets
    for m in _B64_RUN.finditer(data):
        blob = m.group(0)
        try:
            dec = base64.b64decode(blob, validate=True)
        except Exception:
            continue
        if not dec or len(dec) < 6:
            continue
        printable = sum(32 <= c < 127 or c in (9, 10, 13) for c in dec) / len(dec)
        if printable > 0.9:
            text = dec.decode("utf-8", "replace")
            # re-run regex rules on the decoded text
            hit = False
            for rule, sev, rx in _RULES:
                if rx.search(dec):
                    found.append(Finding(rule, sev, _redact(blob), decoded=_redact(dec)))
                    hit = True
            # flag base64 that decodes to a flag/secret-looking token even w/o a rule
            if not hit and re.search(r"[A-Za-z_][A-Za-z0-9_]*\{.*\}|secret|flag|passw",
                                     text, re.I):
                found.append(Finding("base64-encoded-secret", "medium",
                                     _redact(blob), decoded=_redact(dec)))
    return found


def scan(path: str, data: bytes):
    """Return findings for one file (by name heuristics + content rules)."""
    findings = []
    if _SENSITIVE_NAMES.search(path):
        findings.append(Finding("sensitive-filename", "high", path))
    findings.extend(_scan_bytes(data))

    # high-entropy standalone tokens (possible raw keys) — last resort, and skipped
    # for public keys / certs / binaries where high entropy is expected and benign.
    if not findings and not _ENTROPY_SKIP.search(path):
        printable = sum(32 <= c < 127 or c in (9, 10, 13) for c in data[:4096]) / max(1, len(data[:4096]))
        if printable > 0.85:
            for tok in re.findall(rb"[A-Za-z0-9/+_\-=]{%d,}" % ENTROPY_MIN_LEN, data):
                if _shannon(tok) >= ENTROPY_MIN:
                    findings.append(Finding("high-entropy-string", "low", _redact(tok)))
                    break
    return findings


_ENTROPY_SKIP = re.compile(r"(?i)\.(pub|crt|cer|der|p7b|asc|sig|gpg|ico|png|jpg|gz|whl|so)$"
                           r"|(^|/)(bin|sbin|lib|lib64|usr)/")
