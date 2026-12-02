# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Static checks on source code: PAN/SAD exposure, weak crypto, hardcoded secrets, SQL built from strings."""

import itertools
import re

from ..security import KNOWN_SECRETS, TRACK_DATA, check_input, iter_pans
from . import build_report, finding

# Public test card numbers: still flagged, but low severity.
TEST_PANS = frozenset({
    "4111111111111111", "4242424242424242", "4012888888881881", "4000056655665556", "5555555555554444",
    "5105105105105100", "2223003122003222", "378282246310005", "371449635398431", "6011111111111117",
    "6011000990139424", "3056930009020004", "3566002020360505",
})

# SAD field names, matched on identifier parts so card_cvv, cardCvv and CVV2 all hit.
SAD_SINGLE = {"cvv", "cvc", "cav", "cav2", "cvn", "cid", "cvv2", "cvc2", "pinblock", "trackdata", "magstripe"}
SAD_PAIRS = {("pin", "block"), ("track", "data"), ("track", "1"), ("track", "2"), ("card", "verification"),
             ("security", "code"), ("mag", "stripe"), ("full", "track")}
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
IDENT_PART = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_LOG = (r"(?i)\b(log(ger|ging)?|print(f|ln)?|puts|echo|syslog)\b"
        r"|console\.\w+\(|\.(info|debug|warn|warning|error|exception|critical|trace)\(")
LOG_SINK = re.compile(_LOG)
SINK = re.compile(_LOG + r"|\b(insert|save|store|persist|cache|setitem|localstorage|sessionstorage|cookie|dump"
                         r"|serialize|write|fwrite|redis)\b")
# Card number (PAN) variable names such as card_number, cardNumber, pan, ccNum. UI "pan/zoom" code is excluded.
PAN_SINGLE = {"pan", "ccn", "ccnum", "ccnumber", "cardnum", "cardnumber"}
PAN_PAIRS = {("card", "number"), ("card", "num"), ("card", "no"), ("cc", "number"), ("cc", "num"),
             ("credit", "card"), ("debit", "card"), ("primary", "account")}
PAN_UI_WORDS = frozenset({"zoom", "tilt", "scroll", "gesture", "offset", "camera", "x", "y"})
MASKED = re.compile(r"(?i)(?<!un)mask|redact|last_?(4|four)|truncat|token|hash|encrypt|\[\s*-4\s*:")

WEAK_CRYPTO = [
    ("MD5", re.compile(r"(?i)(?<![a-z0-9])md5(?![a-z0-9])")),
    ("SHA-1", re.compile(r"(?i)(?<![a-z0-9])sha-?1(?![a-z0-9])")),
    ("Triple DES", re.compile(r"(?i)(?<![a-z0-9])(3des|tripledes|triple_des|des-?ede3?|desede)(?![a-z0-9])")),
    ("DES", re.compile(r"(?<![A-Za-z0-9])DES(?![A-Za-z0-9])|(?i:(?<![a-z0-9])des(-cbc|-ecb|\.new)\b|['\"]des['\"])")),
    ("RC4", re.compile(r"(?i)(?<![a-z0-9])(rc4|arcfour|arc4)(?![a-z0-9])")),
    ("ECB mode", re.compile(r"(?i)(?<![a-z0-9])(mode_ecb|ecb)(?![a-z0-9])")),
]
WEAK_CRYPTO_ASVS = {"MD5": "V11.4.1", "SHA-1": "V11.4.1", "ECB mode": "V11.3.1"}  # other ciphers: V11.3.2
TRANSPORT_CONTEXT = re.compile(r"(?i)\b(ssl|tls|https|cipher_?suites?|ssl_?ciphers|set_ciphers)\b")

SECRET_ASSIGN = re.compile(
    r"(?i)(?P<name>[a-z0-9_.\-]*(?:password|passwd|pwd|passphrase|secret|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|token|encryption[_-]?key|enc[_-]?key|aes[_-]?key|signing[_-]?key|master[_-]?key)[a-z0-9_]*)"
    r"[\"']?\s*(?::=|=>|[:=])\s*(?P<q>[\"'`])(?P<value>[^\"'`\s]{4,})(?P=q)")
KEY_NAME = re.compile(r"(?i)private[_-]?key|encryption[_-]?key|enc[_-]?key|aes[_-]?key|signing[_-]?key|master[_-]?key"
                      r"|secret[_-]?key")
PLACEHOLDER = re.compile(r"(?i)^(\$\{.*\}|\{\{.*\}\}|<.*>|%\(.*\)s?|x{3,}|\*{3,}|\.{3,}|your[_-].*|.*example.*|"
                         r"dummy|placeholder|redacted|replace[_-]?me|todo|none|null|true|false|undefined)$")
DEFAULT_PASSWORDS = frozenset({"admin", "password", "root", "changeme", "123456", "12345678", "default", "secret",
                               "test", "letmein", "passw0rd", "admin123", "toor"})
CONN_STRING = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@'\"]+:(?P<value>[^\s@/'\"]{3,})@", re.IGNORECASE)

SQL_STATEMENT = re.compile(r"(?i)\b(select\b.*\bfrom|insert\s+into|update\b.*\bset|delete\s+from)\b")
SQL_BUILT_FROM_STRINGS = [
    re.compile(r"""(?i)\bf["'].*\{[^}]+\}"""),                       # Python f-string
    re.compile(r"""["'`]\s*\+\s*[\w$(]|[\w)\]]\s*\+\s*["'`]"""),     # "..." + var
    re.compile(r"""["']\s*\.\s*\$|\$\w+\s*\.\s*["']"""),             # PHP "..." . $var
    re.compile(r"\.format\s*\("),                                   # "...{}".format(var)
    re.compile(r"""["']\s*%\s*[\w(]"""),                             # "... %s" % var
    re.compile(r"`[^`]*\$\{"),                                       # JS template literal
    re.compile(r'\$"[^"]*\{'),                                       # C# interpolated string
    re.compile(r"(?i)\b(string\.format|sprintf|fmt\.sprintf)\s*\("),
]
SQL_FIX = {
    "python": "Use parameter binding, e.g. cursor.execute('SELECT ... WHERE id = %s', (user_id,)) or an ORM.",
    "java": "Use PreparedStatement with ? placeholders (or JPA named parameters).",
    "javascript": "Use parameterized queries, e.g. db.query('SELECT ... WHERE id = $1', [id]).",
    "typescript": "Use parameterized queries, e.g. db.query('SELECT ... WHERE id = $1', [id]).",
    "php": "Use PDO prepared statements with bound parameters.",
    "csharp": "Use SqlCommand parameters (cmd.Parameters.AddWithValue) or an ORM.",
    "go": "Pass values as arguments to db.Query/Exec with ? or $1 placeholders.",
    "ruby": "Use bound parameters, e.g. where('id = ?', id), never string interpolation.",
}


def _named(line: str, singles: set, pairs: set, exclude: frozenset = frozenset()) -> list[str]:
    """Identifiers on the line whose parts (snake_case or camelCase) match the given names."""
    hits = []
    for ident in IDENT.findall(line):
        parts = [p.lower() for p in IDENT_PART.findall(ident)]
        if (any(p in singles for p in parts) or any(pair in pairs for pair in itertools.pairwise(parts))) \
                and not exclude.intersection(parts):
            hits.append(ident)
    return hits


def scan_pans(lines: list[str]) -> list[dict]:
    out = []
    for no, line in enumerate(lines, 1):
        for _, digits in iter_pans(line):
            if digits in TEST_PANS:
                out.append(finding("low", "3.5.1", "Public test card number in source.",
                                   "Fine for test fixtures; make sure real PANs never appear in code, logs or comments.",
                                   line=no, evidence=line))
            else:
                # A PAN in code, data or logs is stored account data (3.5.1); 3.4.1 covers masking on display.
                out.append(finding("critical", "3.5.1", "Unmasked PAN found in code, data or a comment.",
                                   "Remove the PAN. Never hardcode or log full PANs; mask on display (first 6/last 4 at "
                                   "most) and store only tokens or strongly encrypted values.",
                                   line=no, evidence=line, related=["3.4.1"], asvs=["V14.2.4"]))
    return out


def scan_secrets(lines: list[str]) -> tuple[list[dict], set[str]]:
    """Findings plus the secret values seen, so callers can redact them from every finding's evidence."""
    out, values = [], set()
    for no, line in enumerate(lines, 1):
        for m in SECRET_ASSIGN.finditer(line):
            name, value = m.group("name"), m.group("value")
            if PLACEHOLDER.match(value):
                continue
            values.add(value)
            evidence = line.replace(value, "****")
            if value.lower() in DEFAULT_PASSWORDS:
                out.append(finding("high", "2.2.2", "Default or well-known password hardcoded.",
                                   "Change default credentials and load secrets from a secrets manager or environment "
                                   "at runtime.", line=no, evidence=evidence, related=["8.6.2"],
                                   asvs=["V13.2.3", "V6.3.2"]))
            elif KEY_NAME.search(name):
                out.append(finding("critical", "3.6.1", "Cryptographic key hardcoded.",
                                   "Move keys to a KMS/HSM or secrets manager, rotate this key, and restrict access to "
                                   "the fewest custodians.", line=no, evidence=evidence, asvs=["V13.3.1"]))
            else:
                out.append(finding("high", "8.6.2", "Hardcoded credential or secret.",
                                   "Load it from a secrets manager or environment variable, rotate the exposed value, "
                                   "and remove it from version history.", line=no, evidence=evidence,
                                   asvs=["V13.3.1"]))
        for label, pattern, req in KNOWN_SECRETS:
            for m in pattern.finditer(line):
                values.add(m.group(0))
                out.append(finding("critical" if req == "3.6.1" else "high", req, f"{label} found in source.",
                                   "Revoke and rotate it, then load it from a secrets manager at runtime.",
                                   line=no, evidence=line.replace(m.group(0), m.group(0)[:4] + "****"),
                                   asvs=["V13.3.1"]))
        for m in CONN_STRING.finditer(line):
            if not PLACEHOLDER.match(m.group("value")):
                values.add(m.group("value"))
                out.append(finding("high", "8.6.2", "Password embedded in a connection string.",
                                   "Supply credentials from a secrets manager or environment variable.",
                                   line=no, evidence=line.replace(m.group("value"), "****"), asvs=["V13.3.1"]))
    return out, values


def redact_secrets(findings: list[dict], values: set[str]) -> list[dict]:
    for f in findings:
        for v in values:
            if "evidence" in f:
                f["evidence"] = f["evidence"].replace(v, "****")
    return findings


def scan(code: str, language: str = "generic") -> dict:
    lines = check_input(code, "code_snippet").splitlines()
    lang = re.sub(r"[^a-z0-9+#._-]", "", (language or "generic").lower())[:20] or "generic"
    secret_findings, secret_values = scan_secrets(lines)
    findings = scan_pans(lines) + secret_findings
    for no, line in enumerate(lines, 1):
        if TRACK_DATA.search(line):
            findings.append(finding("critical", "3.3.1", "Magnetic-stripe track data pattern found.",
                                    "Never store or log full track data after authorization; delete this data.",
                                    line=no, evidence=TRACK_DATA.sub("[TRACK DATA]", line), asvs=["V14.2.4"]))
        if LOG_SINK.search(line) and not MASKED.search(line) and _named(line, PAN_SINGLE, PAN_PAIRS, PAN_UI_WORDS):
            findings.append(finding(
                "high", "3.5.1", "Card number (PAN) variable appears to be written to a log or console unmasked.",
                "Log a masked value (first 6 / last 4 at most) or a token instead, and purge existing logs that "
                "contain full card numbers.", line=no, evidence=line, related=["3.4.1"], asvs=["V16.2.5"]))
        if _named(line, SAD_SINGLE, SAD_PAIRS):
            redacted = re.sub(r"([\"'])[^\"']*\1", r"\1****\1", line)
            if SINK.search(line):
                findings.append(finding(
                    "critical", "3.3.1", "Sensitive authentication data (CVV/PIN/track) appears to be logged or stored.",
                    "Never log or persist CVV/PIN/track data after authorization. Remove it from logs, databases, caches "
                    "and files.", line=no, evidence=redacted, asvs=["V16.2.5", "V14.2.4"]))
            else:
                findings.append(finding(
                    "medium", "3.3.2", "Code handles sensitive authentication data (CVV/PIN/track).",
                    "Keep SAD in memory only, never write it to logs or storage, and discard it once authorization "
                    "completes. If it must be stored before authorization, encrypt it with strong cryptography.",
                    line=no, evidence=redacted, related=["3.3.1"], asvs=["V14.2.4"]))
        for algo, pattern in WEAK_CRYPTO:
            if pattern.search(line):
                transport = bool(TRANSPORT_CONTEXT.search(line))
                findings.append(finding(
                    "high", "4.2.1" if transport else "3.5.1", f"Weak or deprecated cryptography: {algo}.",
                    "Use TLS 1.2+ with strong cipher suites for data in transit." if transport else
                    "Use AES-GCM (or another authenticated mode) for encryption. To hash card numbers, use a keyed "
                    "cryptographic hash (HMAC-SHA-256 with a managed key) or tokenization, never a plain hash. MD5 "
                    "and SHA-1 are only acceptable for non-security checksums.",
                    line=no, evidence=line,
                    related=["3.5.1.1"] if algo in ("MD5", "SHA-1") and not transport else None,
                    asvs=["V12.1.2"] if transport else [WEAK_CRYPTO_ASVS.get(algo, "V11.3.2")]))
        if SQL_STATEMENT.search(line) and any(p.search(line) for p in SQL_BUILT_FROM_STRINGS):
            findings.append(finding("high", "6.2.4", "SQL statement built with string concatenation or formatting "
                                    "(SQL injection risk).",
                                    SQL_FIX.get(lang, "Use parameterized queries or prepared statements; never build "
                                                "SQL from user input."), line=no, evidence=line,
                                    asvs=["V1.2.4"]))
    return build_report("code", redact_secrets(findings, secret_values), language=lang, lines_scanned=len(lines))
