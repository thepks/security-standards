#!/usr/bin/env python3
"""Turn Trivy and Checkov JSON output into GitHub issues.

Exceptions come from a per-repo YAML file. Every exception needs a reason,
an approver and an expiry date. An expired exception stops suppressing.

Exit codes: 0 ok, 1 findings at or above --fail-severity (report mode),
2 invalid exceptions file or unreadable scanner output.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field

import yaml

LABEL = "security-scan"
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
WARN_DAYS = 14
REQUIRED = ("tool", "id", "scope", "reason", "approver", "expires")
TOOLS = ("trivy", "checkov")
MAX_BODY = 60000


@dataclass
class Finding:
    tool: str
    kind: str  # dependency, misconfig, secret
    id: str
    scope: str  # file path
    severity: str
    title: str
    detail: str = ""
    group: str = ""  # extra key part, e.g. package name for dependency findings
    extra_ids: list = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        raw = "|".join([self.tool, self.kind, self.id, self.scope, self.group])
        return hashlib.sha1(raw.encode()).hexdigest()[:12]


def err(msg: str) -> None:
    print(f"::error::{msg}")


def norm_sev(s) -> str:
    s = (s or "").upper()
    return s if s in SEVERITIES else "UNKNOWN"


# ---------- exceptions ----------

def load_exceptions(path: str, today: dt.date):
    """Return (active, problems). Missing file means no exceptions."""
    if not os.path.exists(path):
        return [], []
    with open(path) as fh:
        data = yaml.safe_load(fh) or []
    if isinstance(data, dict):
        data = data.get("exceptions", [])
    problems, active = [], []
    if not isinstance(data, list):
        return [], [f"{path}: expected a list of exceptions"]
    for i, e in enumerate(data, 1):
        if not isinstance(e, dict):
            problems.append(f"{path} entry {i}: not a mapping")
            continue
        missing = [k for k in REQUIRED if not str(e.get(k, "")).strip()]
        if missing:
            problems.append(f"{path} entry {i}: missing {', '.join(missing)}")
            continue
        if e["tool"] not in TOOLS:
            problems.append(f"{path} entry {i}: tool must be one of {', '.join(TOOLS)}")
            continue
        scope = str(e["scope"]).strip()
        if not scope.strip("*/. ") or scope in ("*", "**", "**/*"):
            problems.append(f"{path} entry {i}: scope must name a file or directory, not the whole repo")
            continue
        try:
            expires = e["expires"] if isinstance(e["expires"], dt.date) else dt.date.fromisoformat(str(e["expires"]))
        except ValueError:
            problems.append(f"{path} entry {i}: expires must be YYYY-MM-DD")
            continue
        days = (expires - today).days
        if days < 0:
            print(f"::warning::Exception for {e['id']} in {scope} expired on {expires}; it no longer suppresses.")
            continue
        if days <= WARN_DAYS:
            print(f"::warning::Exception for {e['id']} in {scope} expires on {expires} ({days} days).")
        active.append({"tool": e["tool"], "id": str(e["id"]), "scope": scope})
    return active, problems


def is_excepted(f: Finding, exceptions) -> bool:
    for e in exceptions:
        if e["tool"] != f.tool or e["id"] != f.id:
            continue
        scope = e["scope"].rstrip("/")
        if fnmatch.fnmatch(f.scope, scope) or f.scope == scope or f.scope.startswith(scope + "/"):
            return True
    return False


# ---------- parsing ----------

def parse_trivy(path: str):
    with open(path) as fh:
        data = json.load(fh)
    out = []
    for r in data.get("Results") or []:
        target = r.get("Target", "")
        for v in r.get("Vulnerabilities") or []:
            fix = v.get("FixedVersion") or "no fix available"
            out.append(Finding(
                "trivy", "dependency", v.get("VulnerabilityID", "?"), target,
                norm_sev(v.get("Severity")), v.get("Title") or v.get("VulnerabilityID", ""),
                f"{v.get('PkgName')} {v.get('InstalledVersion')} (fixed in: {fix})",
                group=v.get("PkgName", "")))
        for m in r.get("Misconfigurations") or []:
            resource = (m.get("CauseMetadata") or {}).get("Resource", "")
            out.append(Finding(
                "trivy", "misconfig", m.get("ID", "?"), target, norm_sev(m.get("Severity")),
                m.get("Title", ""),
                f"Resource: {resource}\n{m.get('Message', '')}\n\nResolution: {m.get('Resolution', '')}",
                group=resource))
        for s in r.get("Secrets") or []:
            # Never include the matched text, only where it is.
            out.append(Finding(
                "trivy", "secret", s.get("RuleID", "?"), target, norm_sev(s.get("Severity")),
                s.get("Title", "Secret found"), f"Line {s.get('StartLine')}"))
    return out


def parse_checkov(path: str):
    with open(path) as fh:
        data = json.load(fh)
    reports = data if isinstance(data, list) else [data]
    out = []
    for rep in reports:
        if not isinstance(rep, dict):
            continue
        for c in (rep.get("results") or {}).get("failed_checks") or []:
            fp = (c.get("file_path") or "").lstrip("/")
            lines = c.get("file_line_range") or []
            where = f"{c.get('resource', '')} lines {lines[0]}-{lines[1]}" if len(lines) == 2 else c.get("resource", "")
            out.append(Finding(
                "checkov", "misconfig", c.get("check_id", "?"), fp,
                norm_sev(c.get("severity") or "MEDIUM"), c.get("check_name", ""),
                f"{where}\n\nGuide: {c.get('guideline') or 'n/a'}", group=c.get("resource", "")))
    return out


def group_dependencies(findings):
    """One issue per package per file, listing every CVE."""
    grouped, others = {}, []
    for f in findings:
        if f.kind != "dependency":
            others.append(f)
            continue
        key = (f.scope, f.group)
        if key not in grouped:
            grouped[key] = Finding("trivy", "dependency", f"pkg:{f.group}", f.scope,
                                   f.severity, f"Vulnerable dependency {f.group}", group=f.group)
            grouped[key].extra_ids = []
        g = grouped[key]
        if SEVERITIES.index(f.severity) < SEVERITIES.index(g.severity):
            g.severity = f.severity
        g.extra_ids.append(f"- {f.id} ({f.severity}): {f.detail}")
    for g in grouped.values():
        g.detail = "\n".join(sorted(set(g.extra_ids)))
    return others + list(grouped.values())


# ---------- issues ----------

def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def marker(f: Finding) -> str:
    return f"<!-- security-scan:{f.fingerprint} -->"


def issue_title(f: Finding) -> str:
    return f"[{f.tool}] {f.id}: {f.title} ({f.scope})"[:240]


def issue_body(f: Finding) -> str:
    body = (
        f"{marker(f)}\n"
        f"**Tool:** {f.tool}\n**Severity:** {f.severity}\n**Type:** {f.kind}\n**Where:** `{f.scope}`\n\n"
        f"{f.detail}\n\n---\n"
        "Opened by the shared security scan. It closes itself when a later scan no longer finds this.\n"
        "To accept the risk, add an entry (reason, approver, expiry) to `.security/exceptions.yml` in a PR.\n"
    )
    return body[:MAX_BODY]


def ensure_labels(repo: str, severities) -> None:
    wanted = {LABEL: "b60205", "autofix": "0e8a16"}
    for s in severities:
        wanted[f"severity:{s.lower()}"] = "d93f0b"
    for name, colour in wanted.items():
        subprocess.run(["gh", "label", "create", name, "--repo", repo, "--color", colour, "--force"],
                       capture_output=True, text=True)


def sync_issues(repo: str, findings, scanned_tools, max_new: int = 20) -> None:
    existing = json.loads(gh("issue", "list", "--repo", repo, "--label", LABEL, "--state", "all",
                             "--limit", "1000", "--json", "number,state,body,title"))
    by_marker = {}
    for i in existing:
        body = i.get("body") or ""
        start = body.find("<!-- security-scan:")
        if start >= 0:
            by_marker[body[start:body.find("-->", start) + 3]] = i
    ensure_labels(repo, {f.severity for f in findings})
    current = set()
    opened = 0
    for f in findings:
        m = marker(f)
        current.add(m)
        issue = by_marker.get(m)
        if issue is None:
            if opened >= max_new:
                continue  # findings are sorted by severity; the rest wait for the next run
            opened += 1
            labels = f"{LABEL},severity:{f.severity.lower()}"
            gh("issue", "create", "--repo", repo, "--title", issue_title(f),
               "--body", issue_body(f), "--label", labels)
            print(f"opened: {issue_title(f)}")
        elif issue["state"] == "CLOSED":
            gh("issue", "reopen", "--repo", repo, str(issue["number"]),
               "--comment", "Still detected by the latest scan. Fix it, or add an entry to `.security/exceptions.yml`.")
            print(f"reopened #{issue['number']}")
    for m, issue in by_marker.items():
        tool = (issue.get("title") or "").split("]")[0].lstrip("[")
        if issue["state"] == "OPEN" and m not in current and tool in scanned_tools:
            gh("issue", "close", "--repo", repo, str(issue["number"]), "--reason", "completed",
               "--comment", "No longer detected by the latest scan.")
            print(f"closed #{issue['number']}")


def write_summary(findings, suppressed: int) -> None:
    lines = [f"## Security scan: {len(findings)} finding(s), {suppressed} excepted", ""]
    for sev in SEVERITIES:
        sub = [f for f in findings if f.severity == sev]
        if sub:
            lines.append(f"### {sev} ({len(sub)})")
            lines += [f"- `{f.tool}` {f.id} in `{f.scope}`: {f.title}" for f in sub]
    text = "\n".join(lines)
    print(text)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as fh:
            fh.write(text + "\n")


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--trivy", required=True)
    p.add_argument("--checkov", required=True)
    p.add_argument("--exceptions", default=".security/exceptions.yml")
    p.add_argument("--repo", required=True)
    p.add_argument("--mode", choices=["issues", "report"], default="report")
    p.add_argument("--fail-severity", default="")
    p.add_argument("--max-new-issues", type=int, default=20)
    a = p.parse_args(argv)

    active, problems = load_exceptions(a.exceptions, dt.date.today())
    if problems:
        for pr in problems:
            err(pr)
        return 2
    try:
        findings = parse_trivy(a.trivy) + parse_checkov(a.checkov)
    except (OSError, ValueError) as ex:
        err(f"Could not read scanner output: {ex}")
        return 2

    kept = [f for f in findings if not is_excepted(f, active)]
    suppressed = len(findings) - len(kept)
    kept = group_dependencies(kept)
    kept.sort(key=lambda f: (SEVERITIES.index(f.severity), f.tool, f.id))
    write_summary(kept, suppressed)

    if a.mode == "issues":
        sync_issues(a.repo, kept, set(TOOLS), a.max_new_issues)
        return 0
    if a.fail_severity:
        limit = SEVERITIES.index(norm_sev(a.fail_severity))
        if any(SEVERITIES.index(f.severity) <= limit for f in kept):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
