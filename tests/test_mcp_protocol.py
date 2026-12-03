# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""End-to-end: start the real pci-dss-mcp server over stdio and drive it with the MCP client SDK."""

import asyncio
import json
import os
import shutil
import sys

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from pci_dss_mcp import data_loader

FULL = len(data_loader.get_dataset().records) > 3
P = "PCI-DSS-4.0.1:"  # the canonical prefix of every ID in a result
TOOLS = {"get_requirement_details", "search_pci_controls", "get_testing_and_evidence_guide", "generate_saq_checklist",
         "get_related_controls", "list_periodic_tasks", "get_post_march_2025_requirements",
         "scan_code_snippet_for_pci", "audit_infrastructure_config", "audit_payment_page_html", "audit_directory"}


def run(scenario):
    """Start a fresh server process, initialize a session, run the scenario, shut down."""
    exe = shutil.which("pci-dss-mcp")
    command, args = (exe, []) if exe else (sys.executable, ["-m", "pci_dss_mcp.server"])
    # The client passes only a minimal environment by default; forward ours so PCI_DSS_DATA_PATH reaches the server.
    params = StdioServerParameters(command=command, args=args, env=dict(os.environ))

    async def main():
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            return await scenario(session)

    return asyncio.run(asyncio.wait_for(main(), timeout=60))


def payload(result) -> dict:
    assert not result.is_error, result.content[0].text
    return json.loads(result.content[0].text)


def test_lists_tools_resources_and_prompts():
    async def scenario(s):
        return (await s.list_tools(), await s.list_resources(), await s.list_resource_templates(),
                await s.list_prompts())

    tools, resources, templates, prompts = run(scenario)
    assert {t.name for t in tools.tools} == TOOLS
    assert all(t.description and t.input_schema["properties"] for t in tools.tools)
    assert all(t.annotations.read_only_hint for t in tools.tools)
    assert [str(r.uri) for r in resources.resources] == ["pci://requirements/overview"]
    assert [t.uri_template for t in templates.resource_templates] == ["pci://requirement/{id}"]
    assert {p.name for p in prompts.prompts} == {"pci_code_review_prompt", "pci_architecture_audit_prompt"}


def test_natural_language_search():
    async def scenario(s):
        return payload(await s.call_tool("search_pci_controls",
                                         {"query": "How do I protect cardholder data in browser scripts?"}))

    res = run(scenario)
    top3 = [m["id"] for m in res["matches"]]
    assert {P + "6.4.3", P + "11.6.1"} <= set(top3) if FULL else top3[0] == P + "6.4.3"


def test_lean_results_are_sent_once_as_compact_text():
    async def scenario(s):
        return (await s.call_tool("search_pci_controls", {"query": "Req 6.4.3"}),
                await s.call_tool("scan_code_snippet_for_pci", {"code_snippet": 'password = "S3cr3t-Pa55word!"'}),
                await s.call_tool("generate_saq_checklist", {"saq_type": "A"}))

    search, scan, checklist = run(scenario)
    assert not checklist.is_error and len(checklist.content) == 1 and checklist.structured_content is None  # Markdown
    for res in (search, scan):  # one text block, no second copy as structured content, no whitespace between tokens
        assert not res.is_error and len(res.content) == 1 and res.structured_content is None
        text = res.content[0].text
        assert text == json.dumps(json.loads(text), separators=(",", ":"), ensure_ascii=False)
    assert search.content[0].text.startswith('{"matches":[{"id":"PCI-DSS-4.0.1:6.4.3","title":"')
    assert search.content[0].text.endswith('","score":1.0}],"total":1}')
    assert scan.content[0].text == '{"findings":[{"line":1,"id":"PCI-DSS-4.0.1:8.6.2","asvs":["ASVS-5.0.0:V13.3.1"]}]}'


def test_dockerfile_and_nginx_audit():
    dockerfile = "FROM node:20\nWORKDIR /app\nUSER root\nCMD node server.js"
    nginx = "server {\n  listen 443 ssl;\n  ssl_certificate /c.crt;\n  ssl_protocols TLSv1 TLSv1.2;\n}"

    async def scenario(s):
        return (payload(await s.call_tool("audit_infrastructure_config",
                                          {"config_content": dockerfile, "config_type": "dockerfile",
                                           "detail": True})),
                payload(await s.call_tool("audit_infrastructure_config",
                                          {"config_content": nginx, "config_type": "nginx", "detail": True})))

    docker, web = run(scenario)
    root = [f for f in docker["findings"] if f["pci_requirement_id"] == P + "2.2.1"]
    assert root and "non-root" in root[0]["remediation_step"]
    tls = [f for f in web["findings"] if f["pci_requirement_id"] == P + "4.2.1" and "TLSv1" in f["issue_description"]]
    assert tls and "TLSv1.2" in tls[0]["remediation_step"]


def test_code_scan_flags_and_masks_test_card():
    async def scenario(s):
        res = await s.call_tool("scan_code_snippet_for_pci",
                                {"code_snippet": 'charge(card="4111 1111 1111 1111", amount=10)', "language": "python",
                                 "detail": True})
        return res.content[0].text, payload(res)

    raw, report = run(scenario)
    assert P + "3.5.1" in [f["pci_requirement_id"] for f in report["findings"]]
    assert "4111 1111 1111 1111" not in raw and "4111111111111111" not in raw
    assert "411111******1111" in raw


def test_errors_are_reported_and_session_survives():
    async def scenario(s):
        unknown = await s.call_tool("get_requirement_details", {"requirement_id": "99.9"})
        too_big = await s.call_tool("search_pci_controls", {"query": "x" * 1000})
        bad_type = await s.call_tool("audit_infrastructure_config", {"config_content": "x", "config_type": "ansible"})
        after = await s.call_tool("get_requirement_details", {"requirement_id": "6.4.3"})
        return unknown, too_big, bad_type, after

    unknown, too_big, bad_type, after = run(scenario)
    assert unknown.is_error and "99.9" in unknown.content[0].text
    assert too_big.is_error and "limit" in too_big.content[0].text
    assert bad_type.is_error and "Unsupported config_type" in bad_type.content[0].text
    assert payload(after)["id"] == P + "6.4.3"


def test_resources_and_prompts_over_protocol():
    async def scenario(s):
        overview = await s.read_resource("pci://requirements/overview")
        record = await s.read_resource("pci://requirement/6.4.3")
        prompt = await s.get_prompt("pci_architecture_audit_prompt", {"architecture_description": "Web app + DB"})
        return overview, record, prompt

    overview, record, prompt = run(scenario)
    assert len(json.loads(overview.contents[0].text)["requirements"]) == 12
    assert json.loads(record.contents[0].text)["id"] == P + "6.4.3"
    assert "get_requirement_details" in prompt.messages[0].content.text
