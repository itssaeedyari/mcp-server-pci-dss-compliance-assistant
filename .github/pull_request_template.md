## What does this change?

<!-- One or two sentences. -->

Closes #<!-- issue number -->

## Checklist

See [CONTRIBUTING.md](../CONTRIBUTING.md) for details.

- [ ] The approach was agreed in the linked issue, and this pull request targets `develop` (only maintainer releases and hotfixes target `main`)
- [ ] No PCI SSC files or text taken from them, and no real card numbers or secrets, anywhere in this pull request
- [ ] New scanner rules use fixed `issue_description` / `remediation_step` text; values from the input go only in `evidence` or `location`
- [ ] Tests cover both a case that triggers the change and one that must not
- [ ] `uv run ruff check .`, `uv run pytest` and `uv run python scripts/preflight_check.py` pass
- [ ] If the README tour output changed: `docs/demo.gif` re-rendered with `scripts/make_demo_gif.py`
- [ ] README or CONTRIBUTING updated if behavior or setup changed
