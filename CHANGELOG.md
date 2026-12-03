# Changelog

Notable changes to this project, newest first. Each released version links to its full release notes. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.0.0] - 2026-12-04

Search and scanner results are now a fraction of their size, and every requirement ID is written in one fixed form that names the standard and its version: `PCI-DSS-4.0.1:6.4.3`. `search_pci_controls` and the four scanners return only IDs and the few fields needed to choose the next call, as one line of JSON. On the benchmark added in this release, a search result went from about 930 estimated tokens to about 75, and a code scan from about 465 to about 57. This release changes what the tools return, so a client that reads the old fields must change: see Upgrading.

### Added

- **Canonical IDs.** Every requirement ID in every result has the form `PCI-DSS-4.0.1:<number>`: `PCI-DSS-4.0.1:6.4.3` for a control, `PCI-DSS-4.0.1:6.4` for a section, `PCI-DSS-4.0.1:A1.1.1` in Appendix A and `PCI-DSS-4.0.1:6.4.3.a` for a testing procedure. ASVS IDs in scanner findings have the form `ASVS-5.0.0:V1.2.4`, which is also what the OWASP ASVS security assistant returns. An assistant can now copy an ID as it is, and an ID cannot be taken for one from another standard or version.
- **Tools accept both forms of an ID**, in any case: `6.4.3`, `Req. 6.4.3` and `pci-dss-4.0.1:6.4.3` name the same control. An ID that names another version of the standard, such as `PCI-DSS-3.2.1:8.3.6`, is refused with a message saying that this server holds v4.0.1, because the same number can be a different requirement in another version.
- **IDs in a search query are looked up, not ranked.** When the query asks for controls by ID (`6.4.3`, `8.3.6 and 8.3.9`, `what does Req 8.3.6 require?`, `PCI-DSS-4.0.1:A1.1.1`), `search_pci_controls` returns exactly those controls with score 1.0, in the order they appear in the query. The filters still apply. A bare number inside a sentence may be a version number, as in `PCI DSS 3.2.1 MFA changes`, so its control comes first with score 1.0 and the ranked matches for the query follow. To get the control alone, write the ID alone, in canonical form, or after `Req`, `Requirement` or `Control`. Appendix A IDs need no marker. A section ID such as `6.4` is ranked as before and puts the controls under it first.
- **`detail` option on the four scanners.** `scan_code_snippet_for_pci`, `audit_infrastructure_config`, `audit_payment_page_html` and `audit_directory` take `detail`, false by default. With `detail=true` they return the full report they returned in 1.2.0: severity, description, fix and masked evidence for each finding.
- **`brief` option on `get_requirement_details`.** With `brief=true` the tool returns only what a control requires and when it applies: `id`, `section_title`, `defined_approach_requirement`, `applicability_notes` and `effective_date_status`. The guidance, testing procedures and estimates are left out. A brief record is about 150 estimated tokens where the full one is about 800, so reading the controls a search found costs about a fifth. The default is unchanged: the full record.
- **`benchmark_mcp.py`** in the repository root measures the latency, result size and ID form of the search and the code scanner. It exits with an error when the search misses a target: a 95th percentile of 15 ms or less on a warm server, 120 estimated tokens or less for a result, and every ID canonical. Run it with `uv run python benchmark_mcp.py`.
- Every tool description ends with the same rule for the assistant: cite the `id` exactly as returned, and never change, shorten or guess one.
- A repeated search is answered from memory. The server keeps the results of the last 512 different searches.

### Changed

- **Breaking: `search_pci_controls` returns `{"matches": [{"id", "title", "score"}], "total": n}`.** `title` is the first sentence of the requirement, cut at 80 characters. The `query`, `search_mode` and `count` fields are gone, and so are the other fields of each result (`section_title`, `requirement`, `effective_date_status`, `derived`). Call `get_requirement_details` with an `id` to read a control.
- **Breaking: `limit` is 3 by default.** It was 10. The maximum is still 50.
- **`total` says how many controls matched.** When it is larger than the number returned, call again with a higher `limit` to get every control on a topic: "password requirements" matches 27 controls, among them all 12 of section 8.3.
- **Breaking: `score` runs from 0 to 1, and matches under 0.45 are left out.** A query about something the standard does not cover now returns no matches, where it used to return the nearest unrelated controls. The score is the keyword (BM25) score divided by the best keyword score. With embeddings it is 0.45 of that plus 0.55 of the cosine similarity. Until now the two rankings were merged by position (reciprocal rank fusion), which gives no score a threshold can be set on. On 23 test queries against the full dataset, the expected control was in the first three results for 20 with the new score and for 21 with the old merge.
- **Breaking: an empty query returns no matches.** It used to list the controls that passed the filters. To list controls, use `get_post_march_2025_requirements`, `list_periodic_tasks`, or `get_requirement_details` with a section or requirement ID.
- **Breaking: scanners return lean findings by default.** A finding is `{"line", "id", "asvs"}`: the line, the PCI DSS requirement, and the ASVS requirements that cover the same issue. `line` is left out when the finding has none, and `asvs` when no ASVS requirement matches. The order is unchanged, most severe first. Findings that are equal in these three fields are merged. Nothing from the scanned input is quoted. Pass `detail=true` for the full report.
- **Breaking: `audit_directory` returns one entry per requirement by default**: `{"files": 9, "findings": [{"id", "asvs", "count", "at": [{"file", "line"}]}]}`, with up to 10 places for each requirement. `"truncated": true` is added when `max_files` stopped the scan.
- **Breaking: the search and the scanners send their result as one line of JSON**, without the line breaks and indentation the other tools' results have.
- **Breaking: `generate_saq_checklist` sends its checklist once, as text.** It used to send a second copy as structured content (`{"result": "..."}`), which doubled the size of the result.
- **Breaking: IDs in the other results are canonical too.** This covers `id`, `parent_id`, `related_requirements` and the testing-procedure IDs in `get_requirement_details`, `get_testing_and_evidence_guide` and `pci://requirement/{id}`; the lists of `get_related_controls`, `list_periodic_tasks` and `get_post_march_2025_requirements`; the checklist of `generate_saq_checklist`; the section and `appendix` IDs of `pci://requirements/overview`; and, in the full scanner reports, `pci_requirement_id`, `related_requirement_ids`, `asvs_requirement_ids` and the keys of `by_requirement` and `by_asvs_requirement`. `requirement_number` stays a number.
- The server loads the embedding model when it starts, not on the first search. Where semantic search is set up, the server starts about half a second later, and the first search takes a few milliseconds where it took over half a second.
- **Periods are quoted as the standard states them.** The server instructions, the note on every `derived` block and `list_periodic_tasks` now tell the assistant to repeat a period exactly as the requirement text has it ("at least once every 12 months", "every 90 days") and never to convert it. The `frequency` label (`Annually`, `Quarterly`) only groups controls.
- The two prompts ask the scanners for the full report and tell the assistant to cite IDs exactly as returned.
- The dataset file and its format are unchanged. The prefix is added when the server loads the file.

### Fixed

- Error messages that begin with a quoted value lost the opening quote: `payment' is not a PCI DSS requirement ID`.

### Upgrading

You do not need to rebuild your dataset or its embeddings. A dataset built by 1.2.0 loads as it is.

If your code or prompts read tool results, change them as follows.

Search, before:

```json
{"query": "payment page scripts", "search_mode": "hybrid", "count": 10,
 "results": [{"id": "6.4.3", "section_title": "...", "requirement": "...", "effective_date_status": "post_march_2025",
              "derived": {"frequency": "Continuous"}, "score": 0.0328}]}
```

Search, now:

```json
{"matches":[{"id":"PCI-DSS-4.0.1:6.4.3","title":"...","score":0.785}],"total":1}
```

Read `matches` in place of `results`, and call `get_requirement_details` for the fields that are gone. If you listed controls with an empty query, use the listing tools named above.

A scanner finding, before:

```json
{"severity": "high", "pci_requirement_id": "4.2.1", "issue_description": "Weak TLS/SSL protocols enabled: TLSv1.",
 "remediation_step": "Use 'ssl_protocols TLSv1.2 TLSv1.3;'.", "asvs_requirement_ids": ["V12.1.1"], "line": 4,
 "evidence": "<scanned_artifact>ssl_protocols TLSv1 TLSv1.2;</scanned_artifact>"}
```

A scanner finding, now:

```json
{"line":4,"id":"PCI-DSS-4.0.1:4.2.1","asvs":["ASVS-5.0.0:V12.1.1"]}
```

Pass `detail=true` to get the first shape back, with the same field names and with `"PCI-DSS-4.0.1:4.2.1"` and `"ASVS-5.0.0:V12.1.1"` as the IDs.

If you compare IDs from any result with your own list, compare against the canonical form, or remove the `PCI-DSS-4.0.1:` prefix first.

## [1.2.0] - 2026-12-03

The dataset now covers every requirement in PCI DSS v4.0.1: Requirements 1-12 and Appendix A1-A3, 280 controls instead of 249. Tool results now separate the tool's own estimates from the standard's text. Every build now runs the same pinned PDF parsers and writes no dataset if the result does not match the PDF.

### Added

- **Appendix A controls**: 30 more controls, from A1 (multi-tenant service providers, 7), A2 (SSL/early TLS on POS POI terminals, 3) and A3 (Designated Entities Supplemental Validation, 20). Look them up like any other control (`get_requirement_details("A1.1.1")`), or list an appendix with `get_requirement_details("A1")`. The `pci://requirements/overview` resource has a new `appendices` list. Appendix controls have `requirement_number` set to null, so the `requirement_number` filters still mean Requirements 1-12.
- **Source fidelity check in `pci-dss-mcp-build`.** After parsing, the builder reads the PDF again with a second PDF library. It checks three things: every text field appears word for word in its PDF column and in document order, no table text was left out, and every requirement and testing-procedure ID printed in the PDF was extracted. The result is in a new "Source fidelity" section of `extraction_report.md`. If any of the three fails, the failures are listed under Parsing warnings and the build stops with an error. It writes no dataset, and a dataset that is already there stays as it was.
- `SECURITY.md`: report vulnerabilities through GitHub private vulnerability reporting (#19).

### Changed

- **Estimated fields are marked in tool results.** The `frequency`, `evidence_types`, `applicable_components`, `data_elements_in_scope`, `automation_potential`, `keywords` and `saq_applicability` values come from keyword rules, not from the standard.
  - `get_requirement_details`, `pci://requirement/{id}` and `get_testing_and_evidence_guide` return these values under a `derived` key, with a note saying so.
  - Control summaries now carry `derived.frequency` instead of `frequency`. Summaries appear in search results, periodic tasks, related controls, post-March-2025 lists and section lists.
  - `list_periodic_tasks` adds a `note` explaining how schedules are estimated.
  - The SAQ checklist labels each frequency as estimated.
  - The server instructions tell the assistant not to present these values as PCI DSS requirements.

  If your code reads these fields from tool results, read them from `derived`.
- `get_post_march_2025_requirements` returns 51 controls instead of 46: 9.5.1.2.1 plus 3 controls in A1 and 1 in A3.
- Appendix A3 controls map to no SAQ, because DESV is reported in its own supplemental report. `saq_applicability` can now be empty.
- Dataset schema: IDs may have any number of levels and an `A1`-`A3` prefix, `requirement_number` may be null, and `saq_applicability` may be empty.
- The builder reads each page's column borders instead of using fixed positions, because the Appendix A tables are laid out differently. Requirements 1-12 come out unchanged.
- The `[build]` extra pins `pdfplumber` and `pymupdf` to exact versions, so every build reads the PDF with the parser versions the extraction was verified with. `uvx` does not use `uv.lock`, so until now each build got the newest versions.
- The builder refuses a PDF that is not PCI DSS v4.0.1 and says so. Until now nothing checked the edition, so another edition such as v4.0 could be parsed as if it were v4.0.1, and any other PDF ended in a traceback.
- The Prioritized Approach workbook cross-check also compares A1 and A2. The workbook has no A3 section.
- README: cut down to the essentials with links to the wiki (#16), and a Glama badge (#17). CONTRIBUTING: a full release checklist (#20).

### Fixed

- **Requirement 9.5.1.2.1 was missing** from the dataset, with its testing procedures, and the build gave no warning. The parser, the workbook cross-check and the schema all stopped at four ID levels, and 9.5.1.2.1 has five.
- **Lookups could answer with the wrong requirement.** `get_requirement_details("9.5.1.2.1")` returned 9.5.1.2, and `"A1.1.1"` returned 1.1.1. IDs are now kept whole, and searching for an exact ID puts that control first.
- Requirement 6.4.1's guidance lost its first heading. The parser no longer discards text without a warning.
- **Spacing where a line wraps now follows the PDF.** The builder joined wrapped lines by rule and got 13 places wrong. It added a space after a dash that ends a line (7 places), inside a link in 3.5.1's guidance, and inside "3.7.1-3.7.8", "800-63" and "800-61". It also removed one space that the standard prints, after "TPSP’s/" in 6.4.3's applicability notes. The builder now joins two lines without a space only where the PDF has none.
- **Missing line breaks.** A paragraph that starts on a new page was run into the paragraph before it, in 22 places: the applicability notes of 3.5.1.1, 8.4.2 and 11.3.2, and 19 guidance texts. In 6.4.1, the "–" sub-bullets and the "OR" between the two options were run into the lines before them. Each now starts a new line. No words changed.

### Upgrading

Rebuild your dataset to get the new controls and the fixes. A dataset built by an earlier version still loads, but it lacks them.

```bash
uvx --from "mcp-server-pci-dss-compliance-assistant[build]" pci-dss-mcp-build /path/to/PCI-DSS-v4_0_1.pdf
```

From a clone, run `uv run --extra build pci-dss-mcp-build data/raw/PCI-DSS-v4_0_1.pdf --out data/processed`.

## [1.1.2] - 2026-12-02

### Fixed

- The PyPI project page shows the quick tour GIF and working links (#10, #12). The server, the builder and the Docker image are unchanged.

## [1.1.1] - 2026-12-02

### Fixed

- The Docker image no longer logs `Ignoring corrupted tree cache file ... Permission denied` when it starts. The embeddings step of `pci-dss-mcp-build` now makes the model folder readable by every user (#8).

## [1.1.0] - 2026-12-02

### Added

- PyPI package `mcp-server-pci-dss-compliance-assistant`, published with Trusted Publishing.
- `pci-dss-mcp-build` (in the `[build]` extra) builds the dataset from your PDF into your user data folder, with an optional Prioritized Approach workbook cross-check. A clone of the repository is no longer needed.
- Docker image on ghcr.io for amd64 and arm64, and an MCP Registry entry.
- Scanner findings carry `asvs_requirement_ids` for the companion OWASP ASVS security assistant, and the `audit_directory` summary adds `by_asvs_requirement`.

### Changed

- The dataset schema moved into the builder package. CONTRIBUTING describes the gitflow workflow.

## [1.0.1] - 2026-11-28

### Changed

- Scanner findings cite the requirement whose scope covers them:
  - unmasked PAN: 3.5.1 (was 3.4.1);
  - exposed remote-admin port: 2.2.4 (was 2.2.5);
  - public storage or database: 1.4.4 (was 1.3.1);
  - disabled log file validation: 10.3.4 (was 10.2.1).

### Added

- FTP (port 21) is detected alongside the other remote-admin ports.

### Fixed

- A card-number variable written to a log or console is flagged under 3.5.1.
- The MD5/SHA-1 remediation points to a keyed cryptographic hash (3.5.1.1) or tokenization for card numbers, instead of SHA-256.

## [1.0.0] - 2026-11-28

First public release:

- 11 read-only tools, 2 resources and 2 prompts.
- Hybrid search: BM25 combined with local embeddings.
- Static scanners for code, infrastructure config, payment pages and whole projects.
- A local pipeline that builds the dataset of the 249 Requirement 1-12 controls from your own copy of the standard.
- A Docker image.

[Unreleased]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/compare/v2.0.0...develop
[2.0.0]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v2.0.0
[1.2.0]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.2.0
[1.1.2]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.1.2
[1.1.1]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.1.1
[1.1.0]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.1.0
[1.0.1]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.0.1
[1.0.0]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.0.0
