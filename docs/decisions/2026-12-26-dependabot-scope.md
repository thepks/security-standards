# Dependabot scope: known-bad fixtures excluded, Trivy not tracked

Date: 2026-12-26
Status: accepted

## Context

`tests/fixtures/known-bad` holds deliberately vulnerable files (an old pinned dependency in `requirements.txt`, a misconfigured `main.tf`, a FAKE secret). The recorded scanner output in `tests/fixtures/recorded` depends on those exact versions.

## Decisions

1. **Excluded: `tests/fixtures/known-bad`.** Dependabot must not bump the vulnerable pin, or the fixture would stop being known-bad and the recorded output would no longer match. `dependabot.yml` lists only `/` for pip, which does not recurse, so no ignore rule is needed. Do not add that directory to any `directory` or `directories` entry.
2. **Checkov is tracked** through `requirements-scan.txt`, which `action.yml` installs. The pip entry for `/` sees it. Bumps are still deliberate: consumers pin this repo by SHA, so a merge changes nothing for them until a tag is cut and a caller bumps its SHA.
3. **Trivy is not tracked by Dependabot.** `action.yml` uses `aquasecurity/trivy-action` at a pinned SHA and sets no `version` input, so the Trivy binary version comes from that action. Bumping the action (github-actions entry) moves Trivy. No custom updater is added. Revisit if Trivy needs pinning separately.
4. **Pip stays weekly**: it covers a security scanner and a test dependency, and the 3-day cooldown and limit of 3 PRs keep volume low. GitHub Actions are monthly, grouped (minor and patch), and never auto-merged.
