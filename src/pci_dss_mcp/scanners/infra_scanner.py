# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Static checks on infrastructure config: Dockerfile, docker-compose, Kubernetes, nginx and Terraform."""

import re

import yaml

from ..security import check_input
from . import build_report, finding
from .code_scanner import redact_secrets, scan_pans, scan_secrets

CONFIG_TYPES = {
    "dockerfile": "dockerfile", "docker": "dockerfile",
    "docker-compose": "docker-compose", "compose": "docker-compose", "docker_compose": "docker-compose",
    "nginx": "nginx",
    "kubernetes": "kubernetes", "k8s": "kubernetes",
    "terraform": "terraform", "tf": "terraform", "hcl": "terraform",
}
SENSITIVE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 1433: "SQL Server",
                   1521: "Oracle", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 3389: "RDP",
                   2375: "Docker API", 5984: "CouchDB"}
REMOTE_ADMIN_PORTS = {21, 22, 23, 3389, 2375}
INSECURE_PORTS = {21, 23, 2375}  # plaintext protocols, so 2.2.5 (insecure services) applies as well
LOCAL_BINDS = {"127.0.0.1", "localhost", "::1", "[::1]"}
ROOT_USERS = {"root", "0", "0:0", "root:root"}


def _port_finding(port: int, where: str, *, line=None, location=None, internet=False, evidence=None) -> dict:
    name = SENSITIVE_PORTS[port]
    if port in REMOTE_ADMIN_PORTS:
        return finding("high", "2.2.4", f"{name} port {port} exposed {where}.",
                       "Do not run remote-admin or plaintext file-transfer services in containers or expose them "
                       "publicly; use a bastion/VPN with MFA, and SFTP instead of FTP.",
                       line=line, location=location, evidence=evidence,
                       related=(["2.2.5"] if port in INSECURE_PORTS else []) + ["1.3.1"],
                       asvs=["V12.3.1"] if port in INSECURE_PORTS else None)
    return finding("high" if internet else "medium", "1.3.1", f"{name} port {port} exposed {where}.",
                   "Keep databases and caches on internal networks only; allow just the application tier through "
                   "network security controls.", line=line, location=location, evidence=evidence,
                   related=["1.2.1"])


# ---------------------------------------------------------------- Dockerfile

def _dockerfile(text: str) -> list[dict]:
    out, user, user_line, stage_line = [], None, None, None
    for no, raw in _logical_lines(text):
        parts = raw.strip().split(None, 1)
        if not parts or parts[0].startswith("#"):
            continue
        instr, arg = parts[0].upper(), parts[1].strip() if len(parts) > 1 else ""
        if instr == "FROM":  # USER is per build stage; only the final stage runs
            user, user_line, stage_line = None, None, no
        elif instr == "USER":
            user, user_line = arg.split()[0] if arg else "", no
        elif instr == "EXPOSE":
            for p in re.findall(r"\d+", arg):
                if int(p) in SENSITIVE_PORTS:
                    out.append(_port_finding(int(p), "via EXPOSE", line=no))
    if stage_line is not None and user is None:
        out.append(finding("high", "2.2.1", "No USER instruction in the final stage, so the container runs as root.",
                           "Add a non-root user (e.g. RUN adduser -D app && USER app) at the end of the Dockerfile.",
                           line=stage_line, related=["2.2.6"]))
    elif user is not None and user.lower() in ROOT_USERS:
        out.append(finding("high", "2.2.1", "Final USER is root.",
                           "Switch to a dedicated non-root user before the CMD/ENTRYPOINT.", line=user_line,
                           related=["2.2.6"]))
    return out


def _logical_lines(text: str):
    """Join backslash-continued lines; yield (first line number, joined text)."""
    buf, start = "", None
    for no, line in enumerate(text.splitlines(), 1):
        start = start or no
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
            continue
        yield start, buf + line
        buf, start = "", None
    if buf:
        yield start, buf


# ---------------------------------------------------------------- YAML (compose / Kubernetes)

def _load_yaml(text: str, multi: bool):
    try:
        docs = list(yaml.safe_load_all(text)) if multi else [yaml.safe_load(text)]
    except yaml.YAMLError as e:  # report the position only: parser messages can quote the (untrusted) input
        mark = getattr(e, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ValueError(f"Could not parse YAML{where}.") from e
    return [d for d in docs if isinstance(d, dict)]


def _compose(text: str) -> list[dict]:
    out = []
    docs = _load_yaml(text, multi=False)
    services = (docs[0].get("services") if docs else None) or {}
    if not isinstance(services, dict):
        raise ValueError("docker-compose file has no 'services' mapping.")  # noqa: TRY004 - bad input, not a bug
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        loc = f"service '{name}'"
        if svc.get("privileged") is True:
            out.append(finding("high", "2.2.1", "Container runs privileged.",
                               "Remove privileged: true; grant only the specific capabilities needed.", location=loc))
        if str(svc.get("network_mode", "")).lower() == "host":
            out.append(finding("high", "1.2.1", "Container uses the host network, bypassing network segmentation.",
                               "Use a dedicated bridge network and publish only required ports.", location=loc,
                               related=["1.3.1"]))
        user = svc.get("user")
        if user is None:
            out.append(finding("medium", "2.2.1", "No user set; the container runs as the image default (often root).",
                               "Set user: to a non-root UID, or add USER to the image.", location=loc))
        elif str(user).lower() in ROOT_USERS:
            out.append(finding("high", "2.2.1", "Container explicitly runs as root.", "Run as a non-root UID.",
                               location=loc))
        caps = {str(c).upper() for c in svc.get("cap_add") or []}
        if caps & {"ALL", "SYS_ADMIN"}:
            out.append(finding("high", "2.2.1", "Dangerous capabilities added (ALL or SYS_ADMIN).",
                               "Drop cap_add ALL/SYS_ADMIN; add only narrowly needed capabilities.", location=loc,
                               evidence=", ".join(sorted(caps))))
        for vol in svc.get("volumes") or []:
            if "docker.sock" in str(vol if not isinstance(vol, dict) else vol.get("source", "")):
                out.append(finding("high", "2.2.1", "Docker socket mounted into the container (root on the host).",
                                   "Remove the docker.sock mount.", location=loc))
        for port in svc.get("ports") or []:
            host_ip, target = _compose_port(port)
            if target in SENSITIVE_PORTS and host_ip not in LOCAL_BINDS:
                out.append(_port_finding(target, "to the host network", location=loc, evidence=str(port)))
    return out


def _compose_port(port) -> tuple[str, int | None]:
    if isinstance(port, dict):
        return str(port.get("host_ip", "0.0.0.0")), _int(port.get("target"))
    parts = str(port).split("/")[0].rsplit(":", 2)
    if len(parts) == 1:  # "5432" publishes the container port on an ephemeral host port
        return "0.0.0.0", _int(parts[0])
    host_ip = parts[0] if len(parts) == 3 else "0.0.0.0"
    return host_ip.strip("[]") if host_ip.startswith("[") else host_ip, _int(parts[-1].split("-")[0])


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _walk(node, seen: set):
    """Yield every dict in a YAML tree once (shared alias nodes are visited only once)."""
    if id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v, seen)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v, seen)


def _kubernetes(text: str) -> list[dict]:
    out = []
    for doc in _load_yaml(text, multi=True):
        kind, name = doc.get("kind", "object"), (doc.get("metadata") or {}).get("name", "unnamed")
        loc = f"{kind} '{name}'"
        if kind == "Service":
            spec = doc.get("spec") or {}
            if spec.get("type") in ("LoadBalancer", "NodePort"):
                for p in spec.get("ports") or []:
                    for port in {_int(p.get("port")), _int(p.get("targetPort"))} & set(SENSITIVE_PORTS):
                        out.append(_port_finding(port, f"through a {spec['type']} Service", location=loc,
                                                 internet=spec["type"] == "LoadBalancer"))
        for pod in (n for n in _walk(doc, set()) if isinstance(n.get("containers"), list)):
            pod_ctx = pod.get("securityContext") or {}
            if pod.get("hostNetwork") is True:
                out.append(finding("high", "1.2.1", "Pod uses hostNetwork, bypassing network policies.",
                                   "Remove hostNetwork: true and use Services/NetworkPolicies.", location=loc,
                                   related=["1.3.1"]))
            for flag in ("hostPID", "hostIPC"):
                if pod.get(flag) is True:
                    out.append(finding("medium", "2.2.1", f"Pod shares the host namespace ({flag}).",
                                       f"Remove {flag}: true.", location=loc))
            for vol in pod.get("volumes") or []:
                if "docker.sock" in str((vol.get("hostPath") or {}).get("path", "")):
                    out.append(finding("high", "2.2.1", "Docker socket mounted via hostPath (root on the node).",
                                       "Remove the docker.sock hostPath volume.", location=loc))
            for c in (pod.get("containers") or []) + (pod.get("initContainers") or []):
                if not isinstance(c, dict):
                    continue
                cloc, ctx = f"{loc} container '{c.get('name', '?')}'", c.get("securityContext") or {}
                if ctx.get("privileged") is True:
                    out.append(finding("high", "2.2.1", "Container runs privileged.",
                                       "Set securityContext.privileged: false.", location=cloc))
                run_as = ctx.get("runAsUser", pod_ctx.get("runAsUser"))
                if run_as == 0:
                    out.append(finding("high", "2.2.1", "Container runs as UID 0 (root).",
                                       "Set runAsUser to a non-zero UID and runAsNonRoot: true.", location=cloc))
                elif ctx.get("runAsNonRoot", pod_ctx.get("runAsNonRoot")) is not True:
                    out.append(finding("medium", "2.2.1", "runAsNonRoot is not enforced; the image may run as root.",
                                       "Set securityContext.runAsNonRoot: true (pod or container level).", location=cloc))
                caps = {str(x).upper() for x in ((ctx.get("capabilities") or {}).get("add") or [])}
                if caps & {"ALL", "SYS_ADMIN"}:
                    out.append(finding("high", "2.2.1", "Dangerous capabilities added (ALL or SYS_ADMIN).",
                                       "Drop ALL capabilities and add back only what is needed.", location=cloc,
                                       evidence=", ".join(sorted(caps))))
                for p in c.get("ports") or []:
                    if _int(p.get("hostPort")) in SENSITIVE_PORTS:
                        out.append(_port_finding(_int(p["hostPort"]), "via hostPort", location=cloc))
    return out


# ---------------------------------------------------------------- nginx

HEADER_ASVS = {"Content-Security-Policy": "V3.4.3", "X-Content-Type-Options": "V3.4.4", "X-Frame-Options": "V3.4.6"}
WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHER_PARTS = ("RC4", "DES", "MD5", "NULL", "EXPORT", "EXP-", "ADH", "AECDH", "LOW")


def _nginx(text: str) -> list[dict]:
    out = []
    lines = [re.sub(r"#.*", "", line) for line in text.splitlines()]
    body = "\n".join(lines)
    for no, line in enumerate(lines, 1):
        if m := re.search(r"\bssl_protocols\s+([^;]+);", line):
            weak = sorted(set(m.group(1).split()) & WEAK_PROTOCOLS)
            if weak:
                out.append(finding("high", "4.2.1", f"Weak TLS/SSL protocols enabled: {', '.join(weak)}.",
                                   "Use 'ssl_protocols TLSv1.2 TLSv1.3;'.", line=no, evidence=line,
                                   asvs=["V12.1.1"]))
        if m := re.search(r"\bssl_ciphers\s+['\"]?([^;'\"]+)", line):
            weak = [c for c in m.group(1).split(":")
                    if c and c[0] not in "!-" and (c.upper() == "ALL" or any(w in c.upper() for w in WEAK_CIPHER_PARTS))]
            if weak:
                out.append(finding("high", "4.2.1", "Weak cipher suites allowed (RC4, DES/3DES, MD5, NULL, EXPORT or "
                                   "anonymous suites).",
                                   "Allow only AEAD suites (ECDHE with AES-GCM or ChaCha20-Poly1305) and exclude "
                                   "!aNULL:!eNULL:!RC4:!3DES:!MD5.", line=no, evidence=line, asvs=["V12.1.2"]))
        if re.search(r"\bserver_tokens\s+on\s*;", line):
            out.append(finding("low", "2.2.6", "server_tokens on discloses the nginx version.",
                               "Set 'server_tokens off;'.", line=no, evidence=line, asvs=["V13.4.6"]))
        if re.search(r"\bautoindex\s+on\s*;", line):
            out.append(finding("medium", "2.2.6", "Directory listing (autoindex) is enabled.",
                               "Set 'autoindex off;'.", line=no, evidence=line, asvs=["V13.4.3"]))
    if not re.search(r"\bserver_tokens\s+off\s*;", body) and not any(f["pci_requirement_id"] == "2.2.6"
                                                                       and "server_tokens" in f["issue_description"]
                                                                       for f in out):
        out.append(finding("low", "2.2.6", "server_tokens is not set to off (nginx shows its version by default).",
                           "Add 'server_tokens off;' in the http block.", asvs=["V13.4.6"]))
    uses_tls = re.search(r"\blisten\s+[^;]*\bssl\b|\bssl_certificate\b", body)
    if uses_tls and not re.search(r"add_header\s+Strict-Transport-Security", body, re.IGNORECASE):
        out.append(finding("medium", "4.2.1", "HSTS header (Strict-Transport-Security) is not set.",
                           "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
                           asvs=["V3.4.1"]))
    if re.search(r"\blisten\s+(?:[\d.:\[\]]*:)?80\b(?![^;]*\bssl\b)", body) and not re.search(
            r"return\s+30[178]\s+https://|rewrite\s+\S+\s+https://", body):
        out.append(finding("medium", "4.2.1", "Plain HTTP listener without a redirect to HTTPS.",
                           "Redirect port 80 to HTTPS (return 301 https://$host$request_uri;).", asvs=["V12.2.1"]))
    for header, fix in (("Content-Security-Policy", "add_header Content-Security-Policy \"default-src 'self'\" always;"),
                        ("X-Content-Type-Options", "add_header X-Content-Type-Options nosniff always;"),
                        ("X-Frame-Options", "add_header X-Frame-Options DENY always; (or CSP frame-ancestors)")):
        if not re.search(rf"add_header\s+{header}\b", body, re.IGNORECASE):
            out.append(finding("medium" if header == "Content-Security-Policy" else "low", "6.2.4",
                               f"Security header {header} is not set (helps prevent XSS/clickjacking).", fix,
                               related=["6.4.3"] if header == "Content-Security-Policy" else None,
                               asvs=[HEADER_ASVS[header]]))
    return out


# ---------------------------------------------------------------- Terraform

RESOURCE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.MULTILINE)
ENCRYPTION_ATTR = {"aws_ebs_volume": "encrypted", "aws_db_instance": "storage_encrypted",
                   "aws_rds_cluster": "storage_encrypted", "aws_efs_file_system": "encrypted",
                   "aws_redshift_cluster": "encrypted", "aws_elasticache_replication_group": "at_rest_encryption_enabled"}
OPEN_CIDR = re.compile(r'"(0\.0\.0\.0/0|::/0)"')


def _block_end(text: str, open_brace: int) -> int:
    """Index of the brace closing the one at open_brace, skipping quoted strings."""
    depth, i, in_str = 0, open_brace, False
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(text)


def _attr(body: str, name: str) -> str | None:
    m = re.search(rf"^\s*{name}\s*=\s*(\"[^\"]*\"|\[[^\]]*\]|[^\s#]+)", body, re.MULTILINE)
    return m.group(1).strip('"') if m else None


def _ingress_open(rule: str) -> list[int] | None:
    """Sensitive ports reachable from 0.0.0.0/0 in one ingress rule (all of them if all ports/protocols are open)."""
    if not OPEN_CIDR.search(rule):
        return None
    if (_attr(rule, "protocol") or _attr(rule, "ip_protocol") or "") in ("-1", "all"):
        return sorted(SENSITIVE_PORTS)
    lo, hi = _int(_attr(rule, "from_port")), _int(_attr(rule, "to_port"))
    if lo is None or hi is None:
        return None
    return [p for p in sorted(SENSITIVE_PORTS) if lo <= p <= hi]


def _terraform(text: str) -> list[dict]:
    out = []
    for m in RESOURCE.finditer(text):
        rtype, rname = m.group(1), m.group(2)
        body = text[m.end():_block_end(text, m.end() - 1)]
        loc, line = f"{rtype}.{rname}", text.count("\n", 0, m.start()) + 1
        acl = _attr(body, "acl")
        if acl in ("public-read", "public-read-write", "authenticated-read"):
            out.append(finding("high", "1.4.4", f"Storage bucket ACL is '{acl}' (publicly readable).",
                               "Use a private ACL and an S3 public access block.", location=loc, line=line,
                               related=["7.2.1"]))
        if rtype == "aws_s3_bucket_public_access_block":
            off = [a for a in ("block_public_acls", "block_public_policy", "ignore_public_acls",
                               "restrict_public_buckets") if _attr(body, a) == "false"]
            if off:
                out.append(finding("high", "1.4.4", f"S3 public access block disabled: {', '.join(off)}.",
                                   "Set all four public access block settings to true.", location=loc, line=line))
        if re.search(r'"Principal"\s*:\s*"\*"|identifiers\s*=\s*\[\s*"\*"\s*\]', body):
            out.append(finding("high", "1.4.4", "Resource policy grants access to any principal (*).",
                               "Restrict the policy to specific accounts/roles.", location=loc, line=line,
                               related=["7.2.1"]))
        if (attr := ENCRYPTION_ATTR.get(rtype)) and _attr(body, attr) != "true":
            out.append(finding("high", "3.5.1", f"Storage is not encrypted at rest ({attr} is not true).",
                               f"Set {attr} = true (with a customer-managed KMS key where possible).",
                               location=loc, line=line))
        if rtype in ("aws_db_instance", "aws_rds_cluster") and _attr(body, "publicly_accessible") == "true":
            out.append(finding("high", "1.4.4", "Database is publicly accessible.",
                               "Set publicly_accessible = false and place it in private subnets.", location=loc,
                               line=line))
        rules = [body] if rtype in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule") else []
        rules += [body[i.end():_block_end(body, i.end() - 1)] for i in re.finditer(r"\bingress\s*\{", body)]
        for rule in rules:
            if rtype == "aws_security_group_rule" and _attr(rule, "type") != "ingress":
                continue
            ports = _ingress_open(rule)
            if ports:
                names = ", ".join(f"{p} ({SENSITIVE_PORTS[p]})" for p in ports[:6]) + ("…" if len(ports) > 6 else "")
                out.append(finding("high", "1.3.1", f"Ingress from 0.0.0.0/0 to sensitive ports: {names}.",
                                   "Limit ingress to known CIDRs or security groups; never expose admin or database "
                                   "ports to the internet.", location=loc, line=line, related=["1.2.1"]))
        if rtype == "aws_cloudtrail" and _attr(body, "enable_logging") == "false":
            out.append(finding("high", "10.2.1", "CloudTrail logging is disabled.",
                               "Set enable_logging = true (and is_multi_region_trail = true).", location=loc,
                               line=line))
        for lm in re.finditer(r"^\s*(logging_enabled|enable_audit_logging|audit_logging)\s*=\s*false", body,
                              re.MULTILINE):
            out.append(finding("medium", "10.2.1", f"Audit logging setting {lm.group(1)} is false.",
                               f"Set {lm.group(1)} = true.", location=loc, line=line))
        if re.search(r"^\s*enable_log_file_validation\s*=\s*false", body, re.MULTILINE):
            out.append(finding("medium", "10.3.4", "Log file validation is disabled, so changes to audit logs would "
                               "go undetected.", "Set enable_log_file_validation = true.", location=loc, line=line,
                               related=["10.2.1"], asvs=["V16.4.2"]))
    return out


AUDITORS = {"dockerfile": _dockerfile, "docker-compose": _compose, "kubernetes": _kubernetes, "nginx": _nginx,
            "terraform": _terraform}


def audit(content: str, config_type: str) -> dict:
    kind = CONFIG_TYPES.get((config_type or "").strip().lower())
    if kind is None:
        raise ValueError(f"Unsupported config_type '{config_type}'. Use one of: {', '.join(AUDITORS)}.")
    lines = check_input(content, "config_content").splitlines()
    secret_findings, secret_values = scan_secrets(lines)
    findings = AUDITORS[kind](content) + secret_findings + scan_pans(lines)
    return build_report("infrastructure", redact_secrets(findings, secret_values), config_type=kind)
