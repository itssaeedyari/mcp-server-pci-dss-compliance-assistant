# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Static scanners: detections, PCI mapping, masking of PANs and secrets, and read-only guardrails."""

import json
import re
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from pci_dss_mcp import server
from pci_dss_mcp.security import MAX_INPUT_CHARS, luhn_valid, mask_pans

REQUIRED_KEYS = {"severity", "pci_requirement_id", "issue_description", "remediation_step"}


def luhn_pan(prefix: str) -> str:
    return next(prefix + d for d in "0123456789" if luhn_valid(prefix + d))


REAL_PAN = luhn_pan("453201511283036")  # not a public test number


def ids(report: dict) -> list[str]:
    assert all(REQUIRED_KEYS <= f.keys() for f in report["findings"])
    return [f["pci_requirement_id"] for f in report["findings"]]


# ---------------------------------------------------------------- code scanner

def test_pan_is_detected_and_never_echoed():
    code = f'card = "{REAL_PAN[:4]} {REAL_PAN[4:8]} {REAL_PAN[8:12]} {REAL_PAN[12:]}"  # customer card\nlog({REAL_PAN})'
    report = server.scan_code_snippet_for_pci(code, "python")
    out = json.dumps(report)
    assert ids(report).count("3.5.1") == 2 and report["findings"][0]["severity"] == "critical"
    assert report["findings"][0]["related_requirement_ids"] == ["3.4.1"]
    assert REAL_PAN not in out and REAL_PAN[:4] + " " + REAL_PAN[4:8] not in out
    assert f"{REAL_PAN[:6]}******{REAL_PAN[-4:]}" in out


def test_test_card_numbers_are_low_severity():
    report = server.scan_code_snippet_for_pci('STRIPE_TEST_CARD = "4242424242424242"')
    assert [(f["severity"], f["pci_requirement_id"]) for f in report["findings"]] == [("low", "3.5.1")]
    assert "4242424242424242" not in json.dumps(report)


def test_sad_logging_vs_handling():
    logged = server.scan_code_snippet_for_pci('logger.info("cvv=%s", card_cvv)')
    assert ("critical", "3.3.1") in [(f["severity"], f["pci_requirement_id"]) for f in logged["findings"]]
    handled = server.scan_code_snippet_for_pci('cardCvv = request.form["cvv"]')
    assert ids(handled) == ["3.3.2"]
    track = server.scan_code_snippet_for_pci(f'raw = "%B{REAL_PAN}^DOE/JOHN^2512101"')
    assert "3.3.1" in ids(track) and REAL_PAN not in json.dumps(track)


@pytest.mark.parametrize(("line", "expected"), [
    ("digest = hashlib.md5(pan.encode()).hexdigest()", "3.5.1"),
    ("cipher = AES.new(key, AES.MODE_ECB)", "3.5.1"),
    ('Cipher.getInstance("DESede/CBC/PKCS5Padding")', "3.5.1"),
    ('ctx.set_ciphers("RC4-SHA")', "4.2.1"),
])
def test_weak_crypto(line, expected):
    assert expected in ids(server.scan_code_snippet_for_pci(line))


def test_hardcoded_secrets_are_redacted():
    code = '''DB_PASSWORD = "S3cr3t-Pa55word!"
AES_KEY = "0123456789abcdef0123456789abcdef"
aws_key = "AKIAIOSFODNN7EXAMPLE"
url = "postgres://app:hunter2hunter2@db:5432/pay"
-----BEGIN RSA PRIVATE KEY-----
admin_password = "admin"'''
    report = server.scan_code_snippet_for_pci(code)
    found = ids(report)
    assert {"8.6.2", "3.6.1", "2.2.2"} <= set(found)
    out = json.dumps(report)
    for secret in ("S3cr3t-Pa55word!", "0123456789abcdef0123456789abcdef", "AKIAIOSFODNN7EXAMPLE", "hunter2hunter2"):
        assert secret not in out


def test_secrets_from_environment_are_not_flagged():
    code = 'password = os.environ["DB_PASSWORD"]\napi_key = "${API_KEY}"\ntoken = "<your-token>"'
    assert server.scan_code_snippet_for_pci(code)["findings"] == []


def test_sql_injection_vs_parameterized():
    bad = 'cur.execute(f"SELECT * FROM users WHERE id = {user_id}")\nq = "DELETE FROM t WHERE id=" + req.id'
    assert ids(server.scan_code_snippet_for_pci(bad, "python")) == ["6.2.4", "6.2.4"]
    good = 'cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))'
    assert server.scan_code_snippet_for_pci(good, "python")["findings"] == []


def test_input_limits():
    with pytest.raises(ToolError, match="empty"):
        server.scan_code_snippet_for_pci("   ")
    with pytest.raises(ToolError, match="limit"):
        server.scan_code_snippet_for_pci("x" * (MAX_INPUT_CHARS + 1))


@pytest.mark.parametrize("line", [
    'logging.info("charging card %s cvv=%s", card_number, cvv)',
    "console.log(`paying with ${cardNumber}`)",
    "print(pan)",
    'logger.debug("unmasked: %s", unmasked_pan)',
])
def test_card_number_variable_written_to_log(line):
    hits = [f for f in server.scan_code_snippet_for_pci(line)["findings"] if "Card number (PAN) variable" in
            f["issue_description"]]
    assert [(f["severity"], f["pci_requirement_id"], f["related_requirement_ids"]) for f in hits] == [
        ("high", "3.5.1", ["3.4.1"])]


@pytest.mark.parametrize("line", [
    'logger.info("card %s", mask_pan(card_number))',      # masked before logging
    'logger.info("card ending %s", card_number[-4:])',    # last four only
    'log.debug("token %s", tokenize(card_number))',       # tokenized
    "card_number = request.form['card']",                 # handled, not logged
    'logger.debug("map moved", pan_x, pan_zoom)',         # UI panning, not a card number
    'logger.info("invalid card number")',                 # words in a message, not a variable
])
def test_card_number_variable_not_flagged_when_safe(line):
    assert not [f for f in server.scan_code_snippet_for_pci(line)["findings"]
                if "Card number (PAN) variable" in f["issue_description"]]


def test_hash_advice_requires_keyed_hash_for_card_numbers():
    f = server.scan_code_snippet_for_pci("token = hashlib.md5(card_number.encode()).hexdigest()")["findings"][0]
    assert f["pci_requirement_id"] == "3.5.1" and f["related_requirement_ids"] == ["3.5.1.1"]
    assert "keyed" in f["remediation_step"] and "SHA-256+" not in f["remediation_step"]
    des = server.scan_code_snippet_for_pci('Cipher.getInstance("DESede/CBC/PKCS5Padding")')["findings"][0]
    assert "related_requirement_ids" not in des


# ---------------------------------------------------------------- infrastructure

def test_dockerfile_root_and_ports():
    report = server.audit_infrastructure_config("FROM python:3.12-slim\nEXPOSE 22 8080\nCMD python app.py",
                                                "Dockerfile")
    assert {"2.2.1", "2.2.4"} <= set(ids(report))
    ssh = next(f for f in report["findings"] if f["pci_requirement_id"] == "2.2.4")
    assert ssh["related_requirement_ids"] == ["1.3.1"]
    plaintext = server.audit_infrastructure_config("FROM python:3.12\nUSER app\nEXPOSE 21 23", "Dockerfile")
    assert [(f["pci_requirement_id"], f["related_requirement_ids"]) for f in plaintext["findings"]
            if f["pci_requirement_id"] == "2.2.4"] == [("2.2.4", ["2.2.5", "1.3.1"])] * 2
    ok = server.audit_infrastructure_config("FROM build AS b\nUSER root\nFROM python:3.12\nUSER app\nCMD x", "docker")
    assert "2.2.1" not in ids(ok)


def test_docker_compose():
    compose = """
services:
  api:
    image: api
    privileged: true
    network_mode: host
    user: root
  db:
    image: postgres
    user: "999"
    ports: ["5432:5432", "127.0.0.1:6379:6379"]
    environment:
      POSTGRES_PASSWORD: "Sup3rS3cretDbPass"
"""
    report = server.audit_infrastructure_config(compose, "docker-compose")
    found = ids(report)
    assert found.count("2.2.1") >= 2 and "1.2.1" in found and "1.3.1" in found and "8.6.2" in found
    assert not any("6379" in json.dumps(f) for f in report["findings"])
    assert "Sup3rS3cretDbPass" not in json.dumps(report)


def test_kubernetes():
    manifest = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: pay}
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: app
          image: pay
          securityContext: {privileged: true, runAsUser: 0}
---
apiVersion: v1
kind: Service
metadata: {name: db}
spec:
  type: LoadBalancer
  ports: [{port: 3306}]
"""
    report = server.audit_infrastructure_config(manifest, "k8s")
    found = ids(report)
    assert "1.2.1" in found and found.count("2.2.1") >= 2 and "1.3.1" in found


def test_yaml_alias_bomb_is_bounded():
    bomb = "a: &a [x, x, x, x, x, x, x, x, x]\n" + "".join(
        f"{c}: &{c} [{', '.join(['*' + p] * 9)}]\n" for p, c in zip("abcdefgh", "bcdefghi"))
    report = server.audit_infrastructure_config(bomb, "kubernetes")
    assert report["findings"] == []


def test_nginx_tls_and_headers():
    weak = """
server {
    listen 443 ssl;
    ssl_certificate /etc/ssl/site.crt;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA:!aNULL';
    server_tokens on;
}"""
    found = ids(server.audit_infrastructure_config(weak, "nginx"))
    assert found.count("4.2.1") >= 3 and "2.2.6" in found and "6.2.4" in found
    strong = """
server_tokens off;
server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384';
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header Content-Security-Policy "default-src 'self'" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
}"""
    assert server.audit_infrastructure_config(strong, "nginx")["findings"] == []


def test_terraform():
    tf = """
resource "aws_s3_bucket_acl" "logs" {
  bucket = aws_s3_bucket.logs.id
  acl    = "public-read"
}
resource "aws_security_group" "db" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_ebs_volume" "data" {
  size = 10
}
resource "aws_cloudtrail" "main" {
  name                       = "trail"
  enable_logging             = false
  enable_log_file_validation = false
}
resource "aws_db_instance" "cards" {
  publicly_accessible = true
  storage_encrypted   = true
}
"""
    found = ids(server.audit_infrastructure_config(tf, "terraform"))
    # Public bucket and public database: 1.4.4; open security-group ingress: 1.3.1.
    assert found.count("1.4.4") == 2 and found.count("1.3.1") == 1 and "3.5.1" in found
    assert "10.2.1" in found and "10.3.4" in found


def test_unsupported_config_type():
    with pytest.raises(ToolError, match="Unsupported config_type"):
        server.audit_infrastructure_config("x", "ansible")


# ---------------------------------------------------------------- payment page

def test_payment_page_sri_and_csp():
    html = """<html><head>
<meta http-equiv="Content-Security-Policy" content="script-src 'self' 'unsafe-inline' https:">
<script src="https://cdn.example.com/analytics.js"></script>
<script src="https://js.example-psp.com/v3/" integrity="sha384-abc" crossorigin="anonymous"></script>
<script src="http://cdn.example.com/legacy.js"></script>
<script src="/static/app.js"></script>
<script>window.x = 1</script>
</head></html>"""
    report = server.audit_payment_page_html(html)
    found = ids(report)
    assert found.count("6.4.3") >= 4 and "11.6.1" in found
    assert len(report["script_inventory"]) == 4 and report["inline_script_count"] == 1
    assert [s["integrity"] for s in report["script_inventory"]] == [False, True, False, False]


def test_payment_page_headers_only():
    assert ids(server.audit_payment_page_html("HTTP/1.1 200 OK\nContent-Type: text/html")) == ["6.4.3"]
    strict = ("Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-r4nd0m' "
              "https://js.example-psp.com; report-to csp")
    assert server.audit_payment_page_html(strict)["findings"] == []


def test_payment_page_masks_pans():
    report = server.audit_payment_page_html(f'<input value="{REAL_PAN}"><script src="https://x.io/a.js"></script>')
    assert REAL_PAN not in json.dumps(report)


# ---------------------------------------------------------------- guardrails

def test_mask_pans_helper():
    assert mask_pans(f"pan={REAL_PAN}") == f"pan={REAL_PAN[:6]}******{REAL_PAN[-4:]}"


def test_server_package_is_read_only():
    forbidden = re.compile(r"\bimport (subprocess|socket|requests|httpx)\b|from (subprocess|socket|urllib|requests|httpx)"
                           r"|\bimport urllib|os\.system|os\.popen|\.write_(text|bytes)\(|open\([^)]*['\"][wax+]")
    src = Path(server.__file__).parent
    hits = [f"{p.name}: {m.group(0)}" for p in src.rglob("*.py") for m in forbidden.finditer(p.read_text())]
    assert hits == []


# ---------------------------------------------------------------- ASVS tags for the companion ASVS server

ASVS_ID = re.compile(r"^V\d{1,2}\.\d{1,2}\.\d{1,2}$")


@pytest.mark.parametrize(("report", "pci_id", "asvs"), [
    (lambda: server.scan_code_snippet_for_pci('cur.execute(f"SELECT * FROM t WHERE id = {x}")', "python"),
     "6.2.4", ["V1.2.4"]),
    (lambda: server.scan_code_snippet_for_pci("digest = hashlib.md5(data).hexdigest()"), "3.5.1", ["V11.4.1"]),
    (lambda: server.scan_code_snippet_for_pci('ctx.set_ciphers("RC4-SHA")'), "4.2.1", ["V12.1.2"]),
    (lambda: server.scan_code_snippet_for_pci('DB_PASSWORD = "S3cr3t-Pa55word!"'), "8.6.2", ["V13.3.1"]),
    (lambda: server.audit_infrastructure_config("FROM x\nUSER app\nEXPOSE 21", "dockerfile"), "2.2.4", ["V12.3.1"]),
    (lambda: server.audit_infrastructure_config("server {\n listen 443 ssl;\n ssl_protocols TLSv1;\n}", "nginx"),
     "4.2.1", ["V12.1.1"]),
    (lambda: server.audit_payment_page_html('<script src="https://cdn.example.com/a.js"></script>'), "6.4.3",
     ["V3.6.1"]),
])
def test_findings_carry_asvs_ids(report, pci_id, asvs):
    assert asvs in [f.get("asvs_requirement_ids") for f in report()["findings"] if f["pci_requirement_id"] == pci_id]


def test_asvs_ids_are_well_formed_and_optional():
    reports = [server.scan_code_snippet_for_pci(f'card = "{REAL_PAN}"\nlogger.info("cvv=%s", card_cvv)'),
               server.audit_infrastructure_config("FROM x\nEXPOSE 22 5432", "dockerfile")]
    tags = [t for r in reports for f in r["findings"] for t in f.get("asvs_requirement_ids", [])]
    assert tags and all(ASVS_ID.match(t) for t in tags)
    ssh = next(f for f in reports[1]["findings"] if f["pci_requirement_id"] == "2.2.4")
    assert "asvs_requirement_ids" not in ssh  # network rules have no ASVS counterpart


def test_instructions_describe_the_companion_server():
    assert "OWASP ASVS security assistant" in server.mcp.instructions
    assert "asvs_requirement_ids" in server.mcp.instructions
