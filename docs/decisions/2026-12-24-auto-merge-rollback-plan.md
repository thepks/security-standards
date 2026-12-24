# Rollback plan for auto-merged Tier 1 dependency bumps

Date: 2026-12-24
Status: proposed, awaiting Graham's yes (merging this PR is the yes)
Part of: the tiered Dependabot triage trial (spec in the private repo thepks/triage-trial, section 7)

## Context

Phase 1 of the trial lets the daily triage turn on GitHub auto-merge for a Tier 1 Dependabot PR on this repo. It goes first, for 1 to 2 days, to check the mechanics before the two repos that deploy to prod. Tier 1 here is a patch bump of a test-only Python package, with `PR Readiness` green and required, at least 3 days old, and at most one auto-merge per day. GitHub Action bumps are never Tier 1.

What a merge to `main` does here:
- `main` requires a PR and the `test` check, with zero approvals. `PR Readiness` becomes required when Graham sets it.
- Nothing is deployed. Consumers pin this repo by SHA, so a merge changes nothing for them until a tag like `v0.1.2` is cut by hand and a caller bumps its SHA. A tag push runs the `Release` workflow, which creates a GitHub Release with generated notes.

## Decision

If an auto-merged bump breaks the tests, the shared scan or the report code, roll back with a revert PR. The agent drafts it and never merges it. Graham decides. The risk is low because of the gap between a merge and a consumer picking it up.

### Roll back when
- The `test` run on `main` after an auto-merge fails.
- The shared scan produces wrong or missing findings after an auto-merge (the known-bad fixtures test is meant to catch this, but only for recorded output, not the real scanners).
- A consumer repo's scan breaks after it bumps to a tag that includes the merge.

### Steps
1. Stop more merges. Set `auto-merge-enabled: no` for security-standards in `/Users/grahamparkes/.kiro/crew/workspace/dependabot-repos.md`, or add the `hold` label to open Dependabot PRs.
2. Identify the merge commit from the `Triage trial log` issue.
3. Make a feature branch from the latest `origin/main` and revert the commit. Open a PR titled `revert: <original title>`. Do not push to `main`.
4. Graham merges the revert PR once `test` and `PR Readiness` pass.
5. **If a tag was cut after the bad merge:** do not delete or move the tag or the release. Consumers may already pin its SHA, and a moved tag breaks that guarantee. Cut a new patch tag from the reverted `main` and tell the consumers to bump to it (twolog, momanddbank and visits call the shared scan; check their workflows for the pinned SHA).
6. Add the `hold` label to the original Dependabot PR (do not close it) and record the cause in the log issue.
7. Write a decision record for what was learned, per section 12A of the trial spec.

## What this cannot undo
- A tag already consumed by another repo. That is fixed forward with a new tag, not by deleting the old one.
- Scan results a consumer already acted on while the bad version was in use.

## Not verified when this was written
- Which consumer repos pin which SHA today. Check each repo's `security-scan.yml` before the first tag after Phase 1 starts.
- That the revert path was rehearsed. It should be rehearsed once on a harmless change before Phase 1 is switched on.

## Revisit when
After the first auto-merge on this repo, after any rollback, or when a consumer repo is added or removed.

## Links
- Trial spec, section 7: thepks/triage-trial, `spec.md`
- Log issue: `Triage trial log` in this repo
