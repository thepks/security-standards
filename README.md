# security-standards

A shared security scan for thepks repos. It runs Trivy (dependencies, secrets,
misconfigurations) and Checkov (Terraform, GitHub Actions workflows), then
opens one GitHub issue per finding. An issue closes itself when a later scan
no longer finds the problem.

This repo is public. Keep it generic: no account IDs, ARNs, domain names or
secrets. Each repo's own exceptions stay in that repo.

## Use it in a repo

1. Copy `examples/security-scan.yml` to `.github/workflows/security-scan.yml`.
2. Replace `<sha>` with a reviewed commit of this repo. Never use `@main`.
3. Copy `examples/exceptions.yml` to `.security/exceptions.yml`.
4. Add `/.security/ @thepks` and `/.github/workflows/ @thepks` to CODEOWNERS.

Pull requests only report to the job summary. Scheduled and `main` runs
manage issues. Issues carry the labels `security-scan` and `severity:<level>`.
Dependency findings are grouped into one issue per package per file.

## Exceptions

Add an entry to `.security/exceptions.yml` in a PR:

```yaml
exceptions:
  - tool: checkov
    id: CKV_AWS_144
    scope: infra/receipts.tf
    reason: Cross-region replication is not needed for receipts.
    approver: graham
    expires: 2027-03-01
```

- All six fields are required. The job fails if one is missing.
- `scope` is a file, directory or glob. A whole-repo scope is rejected.
- After `expires` the entry stops working and the issue reopens. A warning
  appears 14 days before.
- If the same exception is needed in several repos, change the standard here.

## Updating the standard

Callers pin a commit SHA. A change here reaches a repo only when someone
merges a PR that bumps that SHA. Third-party actions inside `action.yml` are
also pinned by SHA, and Dependabot proposes updates.

## Releasing

A merge to `main` changes nothing for callers. To release a change:

1. Merge the change to `main` through a PR.
2. Tag the merge commit with a clean semver tag, for example `v0.1.2`, and
   push the tag. Do not use pre-release suffixes such as `-rc1`.
3. The `Release` workflow creates the GitHub Release for the tag, with notes
   generated from the merged PR titles. Dependabot shows these notes in its
   PR. To add a line about what callers must do, edit the release afterwards
   (`gh release edit v0.1.2 --notes-file notes.md`).
4. Wait for Dependabot. Each caller has a `github-actions` entry in its
   `dependabot.yml`, so within a week it opens a PR that moves the pinned SHA
   to the new tag and updates the `# vX.Y.Z` comment. For an immediate check,
   use Insights, Dependency graph, Dependabot in the caller repo.
5. Read the scan summary on that PR, then merge it in each caller.

Current callers: `thepks/twolog` and `thepks/momanddbank`. A new caller needs
the `github-actions` Dependabot entry for step 4 to work.

Changes that only touch `tests/`, `requirements-dev.txt` or this README do not
need a tag.

## Protecting this repo

`main` needs a PR and a review, blocks force pushes and deletion, and applies
to admins. CODEOWNERS covers everything. Secret scanning with push protection
is on. The repo holds no secrets.

## Development

```
pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
```
