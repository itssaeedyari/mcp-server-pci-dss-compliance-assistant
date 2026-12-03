# Changelog

Notable changes to this project, newest first. Each released version links to its full release notes. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/compare/v1.2.0...develop
[1.2.0]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.2.0
[1.1.2]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.1.2
[1.1.1]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.1.1
[1.1.0]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.1.0
[1.0.1]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.0.1
[1.0.0]: https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/releases/tag/v1.0.0
