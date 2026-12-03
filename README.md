# mcp-server-pci-dss-compliance-assistant

<!-- mcp-name: io.github.itssaeedyari/mcp-server-pci-dss-compliance-assistant -->

[![CI](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/itssaeedyari/mcp-server-pci-dss-compliance-assistant)](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases)
[![License](https://img.shields.io/github/license/itssaeedyari/mcp-server-pci-dss-compliance-assistant)](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/blob/main/LICENSE)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Status](https://img.shields.io/badge/status-experimental-yellow)
[![Glama MCP server](https://glama.ai/mcp/servers/itssaeedyari/mcp-server-pci-dss-compliance-assistant/badges/score.svg)](https://glama.ai/mcp/servers/itssaeedyari/mcp-server-pci-dss-compliance-assistant)

An **independent, community-maintained open-source [MCP](https://modelcontextprotocol.io) server** that helps developers check code and configuration for PCI DSS v4.0.1 readiness, and query a PCI DSS knowledge base that **you build locally** from your own copy of the standard.

![Quick tour: build the local dataset with uvx, connect an MCP client, then ask questions and audit code](https://raw.githubusercontent.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/main/docs/demo.gif)

> **⚠️ Disclaimer & Legal Notice**
>
> * **Experimental Release:** This tool is currently released as an **experimental, community-maintained open-source project**. It is provided *"as-is"* without warranties of any kind and is under active development.
> * **Basis of Implementation:** The parsing logic, rule mappings, and helper tools in this repository are structured around the **PCI DSS v4.0.1** standard documents. However, this repository does **not** redistribute any copyrighted PCI SSC documents; users must obtain official files directly from the PCI Security Standards Council.
> * **No Official Affiliation:** *PCI DSS* and *PCI Security Standards Council* are registered trademarks of PCI Security Standards Council, LLC. This project is an independent developer utility and is **not** affiliated with, endorsed, sponsored, or certified by PCI SSC.
> * **Not a Formal Assessment:** This tool is intended solely to assist developers and security teams with technical readiness and code/configuration hygiene. It does **not** constitute legal/compliance advice and does **not** replace a formal assessment by a Qualified Security Assessor (QSA) or official SAQ/ROC validation.

## What it does

- **Look up the standard:** fetch any of the 280 controls in Requirements 1-12 and Appendix A1-A3, search them in plain language, group testing procedures for audit prep, list periodic tasks and the controls that became mandatory on 31 March 2025, and build SAQ checklists. Frequencies, evidence types, components and the SAQ mapping are the tool's rule-based estimates, so they come back under `derived`, apart from the standard's text.
- **Check your code and config:** flag PANs, card-number variables written to logs, CVV/PIN/track data handling, weak crypto, hardcoded secrets and SQL built from strings in source code; root/privileged containers, exposed ports, weak TLS, public or unencrypted storage and disabled audit logging in Dockerfile, docker-compose, Kubernetes, nginx and Terraform (AWS resources); and missing SRI or weak CSP on payment pages (6.4.3 / 11.6.1).
- **Audit a whole project:** `audit_directory` walks a local folder read-only, sends each file to the right scanner and returns one gap analysis grouped by severity and PCI DSS requirement.
- **Cover application security too:** findings carry the matching OWASP ASVS 5.0.0 requirement IDs, and with the companion [OWASP ASVS security assistant](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant) connected the two servers work as one; see [Working with the OWASP ASVS security assistant](#working-with-the-owasp-asvs-security-assistant).

## Quickstart

You need [uv](https://docs.astral.sh/uv/) (it installs Python 3.11+ for you if needed) and your own copy of the standard.

1. **Download the standard.** Get `PCI-DSS-v4_0_1.pdf` from the [PCI SSC Document Library](https://www.pcisecuritystandards.org/document_library/). This project cannot ship it.
2. **Build your local dataset** (about a minute):

   ```bash
   uvx --from "mcp-server-pci-dss-compliance-assistant[build]" pci-dss-mcp-build ~/Downloads/PCI-DSS-v4_0_1.pdf
   ```

   It parses the PDF on your machine and writes the dataset to your user data folder, where the server looks for it. Nothing is uploaded. No AI model reads the PDF: a fixed parser with pinned library versions does, so the result does not depend on your assistant or model. The build checks every text field against the PDF and writes no dataset if they differ. Rerun it whenever you replace the PDF. For the folder locations and the build options, see [Installation](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Installation).
3. **Add the server to your client** (below). The client starts it with `uvx mcp-server-pci-dss-compliance-assistant`.

Always use the full package name with `uvx`: the short name `pci-dss-mcp` on PyPI belongs to an unrelated project.

### Connect a client

Ready-made configs are in [`examples/`](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/tree/main/examples).

| Client | Example | Where it goes |
|---|---|---|
| Claude Desktop | [`claude_desktop_config.json`](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/blob/main/examples/claude_desktop_config.json) | Settings > Developer > Edit Config |
| Cursor | [`cursor_mcp.json`](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/blob/main/examples/cursor_mcp.json) | `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` |
| VS Code | [`vscode_mcp.json`](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/blob/main/examples/vscode_mcp.json) | `.vscode/mcp.json` (project), or **MCP: Open User Configuration** for every project |
| Claude Code | `claude mcp add pci-dss -- uvx mcp-server-pci-dss-compliance-assistant` | Run it in a terminal |
| Any client, via Docker | [`docker_mcp.json`](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/blob/main/examples/docker_mcp.json) | Your client's MCP config; see [Docker](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Installation#docker) |

```json
{
  "mcpServers": {
    "pci-dss": {
      "command": "uvx",
      "args": ["mcp-server-pci-dss-compliance-assistant"]
    }
  }
}
```

VS Code uses `"servers"` instead of `"mcpServers"` and adds `"type": "stdio"` to the entry. Desktop apps may not see your shell's `PATH`: if the server does not start, replace `"uvx"` with the full path from `which uvx` (`where uvx` on Windows).

Then ask, for example: *"Is this Dockerfile OK for our payment service?"* or *"How must we store card numbers?"* If the assistant answers from memory instead of using the tools, see the [tips](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Connecting-Clients#tips).

Docker, installing from source and configuration are covered in [Installation](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Installation). If something does not work, see [Troubleshooting and FAQ](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Troubleshooting-and-FAQ).

## Tools

| Tool | Returns |
|---|---|
| `get_requirement_details` | Full record for a control (`"6.4.3"`, `"A1.1.1"`, `"PCI-DSS-4.0.1:6.4.3"`), or a summary list of the controls under a section (`"6.4"`), requirement (`"6"`) or appendix (`"A1"`). With `brief=true`: only what the control requires and when it applies, at about a fifth of the size |
| `search_pci_controls` | The best matches for a plain-language query or a requirement ID, each as `id`, `title` and `score`: 3 by default, at most 50, with `total` saying how many matched. Optional filters by requirement, component, frequency and effective date |
| `get_testing_and_evidence_guide` | Testing procedures grouped by Examine / Interview / Observe / Test, plus estimated evidence types and frequency |
| `generate_saq_checklist` | Markdown checklist for `SAQ-A`, `SAQ-A-EP` or `SAQ-D` (the SAQ mapping is approximate) |
| `get_related_controls` | The control, the controls it references, and the controls that reference it |
| `list_periodic_tasks` | Controls with a given schedule: continuous, upon change, quarterly, semi-annually or annually |
| `get_post_march_2025_requirements` | Controls that were best practice until 31 March 2025 (51: 47 in Requirements 1-12, 4 in Appendix A) |
| `scan_code_snippet_for_pci` | Findings for PANs, card numbers written to logs, SAD, weak crypto, hardcoded secrets, SQL built from strings |
| `audit_infrastructure_config` | Misconfiguration findings for a Dockerfile, docker-compose, Kubernetes, nginx or Terraform (AWS resources) file |
| `audit_payment_page_html` | SRI and CSP findings, a script inventory, and the effective `script-src` |
| `audit_directory` | Findings for a whole project folder, grouped by requirement, with a count, file paths and lines |

Every requirement ID in a result is written in full, with the standard and its version: `PCI-DSS-4.0.1:6.4.3`, or `ASVS-5.0.0:V12.1.1` for an OWASP ASVS requirement. The tools also accept the short form (`6.4.3`, `Req. 6.4.3`).

The search and the four scanners return short results as one line of JSON, so a call costs few tokens. `search_pci_controls` returns the matches to choose from. A requirement ID in the query returns exactly that control. Call `get_requirement_details` with an `id` to read the requirement, and add `brief=true` when you need only its text:

```json
{"matches":[{"id":"PCI-DSS-4.0.1:6.4.3","title":"<first sentence of the requirement, up to 80 characters>","score":0.785}],"total":1}
```

A scanner finding has the line, the PCI DSS requirement and, when an OWASP ASVS 5.0.0 requirement covers the same issue, its ID. `audit_directory` returns one entry per requirement instead, with a count and up to 10 places (`file` and `line`):

```json
{"findings":[{"line":4,"id":"PCI-DSS-4.0.1:4.2.1","asvs":["ASVS-5.0.0:V12.1.1"]}]}
```

Pass `detail=true` to a scanner for the full report. Each finding then has a `severity`, a `pci_requirement_id`, an `issue_description` and a `remediation_step`, plus `asvs_requirement_ids`, and a line or location and masked evidence where available:

```json
{
  "severity": "high",
  "pci_requirement_id": "PCI-DSS-4.0.1:4.2.1",
  "issue_description": "Weak TLS/SSL protocols enabled: TLSv1.",
  "remediation_step": "Use 'ssl_protocols TLSv1.2 TLSv1.3;'.",
  "asvs_requirement_ids": ["ASVS-5.0.0:V12.1.1"],
  "line": 4,
  "evidence": "<scanned_artifact>ssl_protocols TLSv1 TLSv1.2;</scanned_artifact>"
}
```

Parameters, example output, the resources and the prompts are in the [Tools Reference](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Tools-Reference), and every check the scanners run is in [Scanner Rules](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Scanner-Rules).

<a id="working-with-the-owasp-asvs-security-assistant"></a>

## Working with the OWASP ASVS security assistant

PCI DSS Requirement 6.2.4 asks you to prevent common software attacks; the [OWASP ASVS security assistant](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant) is a separate, companion MCP server that spells out what that means for application code. It ships with OWASP ASVS 5.0.0 (no dataset to build) and scans code, HTTP headers and nginx for issues such as unsafe deserialization, JWT signature bypasses, disabled TLS verification and missing security headers. This server works without it; connect both for payment applications. MCP servers do not call each other: the assistant in your client uses both, and each server tells it how to use the other.

Both servers write IDs the same way, so a finding from one can be looked up in the other. Scanner findings here carry the matching ASVS IDs in `asvs` (`asvs_requirement_ids` with `detail=true`), such as `ASVS-5.0.0:V1.2.4`. Findings from the ASVS assistant carry PCI DSS IDs in `pci`, such as `PCI-DSS-4.0.1:6.2.4`.

Setup, the shared requirement IDs, where the two standards disagree and the combined review are covered in [Working with OWASP ASVS](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Working-with-OWASP-ASVS).

## Security model

The server is read-only and offline: it makes no file writes, network calls or subprocess calls, and tests enforce this. Inputs are size-capped, card numbers and secrets are masked in every result, and anything quoted from scanned input is wrapped in `<scanned_artifact>` tags so the model treats it as data. `audit_directory` stays inside the folder you give it: it refuses system folders and your home folder itself, and never follows symlinks. Details are in [How It Works](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/How-It-Works#security-model).

## Documentation

The [wiki](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki) has the full documentation:

- [Installation](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Installation): uvx, Docker, from source, updating
- [Connecting Clients](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Connecting-Clients): every client, tips, testing with the MCP Inspector
- [Tools Reference](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Tools-Reference) and [Scanner Rules](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Scanner-Rules)
- [How It Works](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/How-It-Works): architecture, the local dataset, search, security model, configuration
- [Working with OWASP ASVS](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Working-with-OWASP-ASVS)
- [Troubleshooting and FAQ](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Troubleshooting-and-FAQ)

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/blob/main/CONTRIBUTING.md) first: it covers the workflow (open an issue, agree on the approach, then send a pull request into `develop`), setup, the checks to run, how to add a scanner rule, and the one rule every change must follow, which is that no PCI SSC documents, text from them, real card data or secrets may enter the repository. Issues and pull requests use templates that ask you to confirm this.

## License

The code in this repository is released under the [Apache License 2.0](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/blob/main/LICENSE); see also [NOTICE](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/blob/main/NOTICE). The license does not cover PCI SSC documents or any text extracted from them, which remain the property of PCI Security Standards Council, LLC.
