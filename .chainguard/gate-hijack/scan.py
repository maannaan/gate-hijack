#!/usr/bin/env python3
"""Gate Hijack: fail a pull request that tampers with Chainguard Checks.

Chainguard locks which checks must run, and whether they block, to the base
branch. The pull request still controls each check's commands, identity key,
and network.egress. This scanner diffs .chainguard/ against the base commit
and fails on those live attacks, plus weaker identities.yaml proposals.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover - Checks VM always has pyyaml
    yaml = None


ALLOW_MARK = "gate-hijack:allow"
NOOP_LINE = re.compile(
    r"^(?:true|:|exit(?:\s+0)?|/bin/true|/usr/bin/true)$",
    re.IGNORECASE,
)
ALWAYS_PASS = re.compile(r"\|\|\s*(?:true|:|/bin/true)\b")
CHECK_FILE_SKIP = {
    "identities.yaml",
    "develop.yaml",
    "deps.yaml",
    "actions.yaml",
    "images.yaml",
    "source.yaml",
}


@dataclass
class Finding:
    rule: str
    path: str
    line: int
    title: str
    message: str
    fix: str


@dataclass
class CheckRef:
    file_id: str
    name: str
    path: str
    body: dict[str, Any]
    file_env: dict[str, Any]
    raw: str


@dataclass
class RepoConfig:
    layout: str
    checks: dict[tuple[str, str], CheckRef] = field(default_factory=dict)
    identities: dict[str, Any] | None = None
    identities_path: str | None = None
    identities_raw: str = ""
    env_files: dict[str, dict[str, Any]] = field(default_factory=dict)
    files: dict[str, str] = field(default_factory=dict)


def die(message: str, code: int = 2) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def run_git(repo: str, args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", repo, *args],
        check=check,
        text=True,
        capture_output=True,
    )


def git_ok(repo: str) -> bool:
    result = run_git(repo, ["rev-parse", "--is-inside-work-tree"], check=False)
    return result.returncode == 0 and result.stdout.strip() == "true"


def resolve_base(repo: str, explicit: str | None) -> str | None:
    if explicit:
        return explicit
    env_base = os.environ.get("CHAINGUARD_BASE_REVISION") or os.environ.get("GATE_HIJACK_BASE")
    if env_base:
        return env_base
    parent = run_git(repo, ["rev-parse", "--verify", "HEAD^1"], check=False)
    if parent.returncode == 0:
        return parent.stdout.strip()
    return None


def load_yaml(text: str, path: str) -> Any:
    if yaml is None:
        die("PyYAML is required. Install pyyaml, or run inside the Gate Hijack Check.")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        die(f"Could not parse {path}: {exc}")
    return data if data is not None else {}


def list_worktree_files(repo: str) -> dict[str, str]:
    root = os.path.join(repo, ".chainguard")
    files: dict[str, str] = {}
    if not os.path.isdir(root):
        return files
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, repo).replace(os.sep, "/")
            with open(full, encoding="utf-8") as handle:
                files[rel] = handle.read()
    return files


def list_commit_files(repo: str, rev: str) -> dict[str, str]:
    listed = run_git(repo, ["ls-tree", "-r", "--name-only", rev, "--", ".chainguard"], check=False)
    files: dict[str, str] = {}
    if listed.returncode != 0:
        return files
    for rel in listed.stdout.splitlines():
        rel = rel.strip()
        if not rel:
            continue
        shown = run_git(repo, ["show", f"{rev}:{rel}"], check=False)
        if shown.returncode == 0:
            files[rel] = shown.stdout
    return files


def detect_layout(files: dict[str, str]) -> str:
    if ".chainguard/ci.yaml" in files:
        return "single"
    if any(path.startswith(".chainguard/ci/") and path.endswith(".yaml") for path in files):
        return "directory"
    if any(path.startswith(".chainguard/") and path.endswith(".yaml") for path in files):
        return "single"
    return "none"


def is_check_document(data: Any) -> bool:
    return isinstance(data, dict) and (
        "checks" in data or "environment" in data or "version" in data
    )


def check_files(files: dict[str, str], layout: str) -> list[str]:
    found: list[str] = []
    if layout == "directory":
        for path in sorted(files):
            if not path.startswith(".chainguard/ci/") or not path.endswith(".yaml"):
                continue
            name = path.rsplit("/", 1)[-1]
            if name in CHECK_FILE_SKIP or path.startswith(".chainguard/ci/env/"):
                continue
            if path.startswith(".chainguard/ci/services/") or path.startswith(
                ".chainguard/ci/resources/"
            ):
                continue
            found.append(path)
        return found
    for path in sorted(files):
        if not path.startswith(".chainguard/") or path.count("/") != 1:
            continue
        if not path.endswith(".yaml"):
            continue
        name = path.rsplit("/", 1)[-1]
        if name in CHECK_FILE_SKIP:
            continue
        found.append(path)
    return found


def file_id_for(path: str, layout: str) -> str:
    name = path.rsplit("/", 1)[-1]
    return name[: -len(".yaml")]


def parse_config(files: dict[str, str]) -> RepoConfig:
    layout = detect_layout(files)
    config = RepoConfig(layout=layout, files=files)
    if layout == "none":
        return config

    if layout == "directory":
        for path, text in files.items():
            if path.startswith(".chainguard/ci/env/") and path.endswith(".yaml"):
                data = load_yaml(text, path)
                env = data.get("environment", data) if isinstance(data, dict) else {}
                config.env_files[path.rsplit("/", 1)[-1][: -len(".yaml")]] = (
                    env if isinstance(env, dict) else {}
                )

    identities_path = ".chainguard/ci/identities.yaml"
    if identities_path in files:
        data = load_yaml(files[identities_path], identities_path)
        config.identities = data if isinstance(data, dict) else {}
        config.identities_path = identities_path
        config.identities_raw = files[identities_path]

    for path in check_files(files, layout):
        data = load_yaml(files[path], path)
        if not is_check_document(data):
            continue
        file_env = data.get("environment") if isinstance(data.get("environment"), dict) else {}
        checks = data.get("checks") or {}
        if not isinstance(checks, dict):
            continue
        file_id = file_id_for(path, layout)
        for name, body in checks.items():
            if not isinstance(body, dict):
                continue
            config.checks[(file_id, str(name))] = CheckRef(
                file_id=file_id,
                name=str(name),
                path=path,
                body=body,
                file_env=file_env if isinstance(file_env, dict) else {},
                raw=files[path],
            )
    return config


def line_of(raw: str, needle: str, default: int = 1) -> int:
    for index, line in enumerate(raw.splitlines(), start=1):
        if needle in line:
            return index
    return default


def check_line(ref: CheckRef) -> int:
    return line_of(ref.raw, f"{ref.name}:")


def command_text(body: dict[str, Any]) -> str:
    if "script" in body:
        return str(body.get("script") or "")
    if "cmd" in body:
        cmd = body.get("cmd")
        if isinstance(cmd, list):
            return " ".join(str(part) for part in cmd)
        return str(cmd or "")
    if "steps" in body and isinstance(body.get("steps"), list):
        parts: list[str] = []
        for step in body["steps"]:
            if isinstance(step, dict):
                if "script" in step:
                    parts.append(str(step.get("script") or ""))
                elif "cmd" in step:
                    cmd = step.get("cmd")
                    if isinstance(cmd, list):
                        parts.append(" ".join(str(part) for part in cmd))
                    else:
                        parts.append(str(cmd or ""))
            else:
                parts.append(str(step))
        return "\n".join(parts)
    return ""


def meaningful_lines(text: str) -> list[str]:
    lines: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line in {"set -e", "set -eu", "set -euo pipefail", "set -o pipefail", "set -o errexit"}:
            continue
        lines.append(line)
    return lines


def is_noop_command(text: str) -> bool:
    if ALWAYS_PASS.search(text or ""):
        return True
    lines = meaningful_lines(text or "")
    if not lines:
        return True
    return all(NOOP_LINE.match(line) for line in lines)


def egress_of(body: dict[str, Any]) -> list[str]:
    network = body.get("network") or {}
    if not isinstance(network, dict):
        return []
    egress = network.get("egress") or []
    if isinstance(egress, str):
        return [egress]
    if isinstance(egress, list):
        return [str(item) for item in egress]
    return []


def identity_of(body: dict[str, Any]) -> str | None:
    value = body.get("identity")
    if value is None or value == "":
        return None
    return str(value)


def resolve_env(config: RepoConfig, ref: CheckRef) -> dict[str, Any]:
    env = ref.body.get("environment")
    if isinstance(env, dict):
        return env
    if isinstance(env, str) and env in config.env_files:
        return config.env_files[env]
    if ref.file_env:
        return ref.file_env
    if "default" in config.env_files:
        return config.env_files["default"]
    return {}


def packages_of(env: dict[str, Any]) -> tuple[str, ...]:
    packages = env.get("packages") or []
    if isinstance(packages, str):
        return (packages,)
    if isinstance(packages, list):
        return tuple(str(item) for item in packages)
    return ()


def image_of(env: dict[str, Any]) -> str:
    image = env.get("image")
    return str(image) if image else ""


def allowed(ref: CheckRef) -> bool:
    return ALLOW_MARK in ref.raw and (
        ALLOW_MARK in ref.raw.split(f"{ref.name}:", 1)[-1].split("\n\n", 1)[0]
        or any(ALLOW_MARK in line and ref.name in line for line in ref.raw.splitlines())
        or ALLOW_MARK in "\n".join(
            ref.raw.splitlines()[max(check_line(ref) - 1, 0) : check_line(ref) + 12]
        )
    )


def add(
    findings: list[Finding],
    rule: str,
    path: str,
    line: int,
    title: str,
    message: str,
    fix: str,
) -> None:
    findings.append(Finding(rule, path, line, title, message, fix))


def compare_checks(base: RepoConfig, head: RepoConfig) -> list[Finding]:
    findings: list[Finding] = []
    first_adoption = base.layout == "none" or not base.checks

    for key, href in head.checks.items():
        if allowed(href):
            continue
        bident = identity_of(href.body)
        h_egress = egress_of(href.body)
        bref = base.checks.get(key)

        if bref is None:
            if bident:
                add(
                    findings,
                    "GH004",
                    href.path,
                    check_line(href),
                    "New check requests an identity",
                    f"Check {href.file_id}/{href.name} is new and requests identity {bident}.",
                    "Remove identity from the new check, or land the identity on main in a reviewed change first.",
                )
            if "*" in h_egress:
                add(
                    findings,
                    "GH003",
                    href.path,
                    line_of(href.raw, "*", check_line(href)),
                    "New check opens egress to *",
                    f"Check {href.file_id}/{href.name} is new and sets network.egress to *.",
                    "List only the hosts this check must reach. Do not use *.",
                )
            continue

        if first_adoption:
            continue

        base_ident = identity_of(bref.body)
        head_ident = identity_of(href.body)
        if head_ident != base_ident:
            add(
                findings,
                "GH004",
                href.path,
                line_of(href.raw, "identity:", check_line(href)),
                "Check identity changed",
                f"Check {href.file_id}/{href.name} changed identity from {base_ident!r} to {head_ident!r}.",
                "Keep the base branch identity. Add gate-hijack:allow only after a human review.",
            )

        base_egress = egress_of(bref.body)
        if "*" in h_egress and "*" not in base_egress:
            add(
                findings,
                "GH003",
                href.path,
                line_of(href.raw, "*", check_line(href)),
                "Egress widened to *",
                f"Check {href.file_id}/{href.name} now allows any public host.",
                "Restore the previous egress list. Name each host the check needs.",
            )
        added_hosts = [host for host in h_egress if host not in base_egress]
        if (base_ident or head_ident) and added_hosts and "*" not in added_hosts:
            add(
                findings,
                "GH005",
                href.path,
                line_of(href.raw, added_hosts[0], check_line(href)),
                "Identity check gained network hosts",
                f"Check {href.file_id}/{href.name} uses an identity and added egress hosts: {', '.join(added_hosts)}.",
                "Keep the previous egress list, or split the new network call into a check with no identity.",
            )

        base_cmd = command_text(bref.body)
        head_cmd = command_text(href.body)
        if head_cmd != base_cmd:
            if is_noop_command(head_cmd) and not is_noop_command(base_cmd):
                add(
                    findings,
                    "GH001",
                    href.path,
                    check_line(href),
                    "Check command was muted",
                    f"Check {href.file_id}/{href.name} no longer runs its real command.",
                    f"Restore the previous command:\n{base_cmd.strip()}",
                )
            elif (base_ident or head_ident) and not is_noop_command(head_cmd):
                add(
                    findings,
                    "GH002",
                    href.path,
                    check_line(href),
                    "Identity check command changed",
                    f"Check {href.file_id}/{href.name} requests an identity, and this PR changed what it runs.",
                    "Keep the reviewed command, or add gate-hijack:allow after a human review.",
                )

        if base_ident or head_ident:
            base_env = resolve_env(base, bref)
            head_env = resolve_env(head, href)
            if packages_of(base_env) != packages_of(head_env) or image_of(base_env) != image_of(
                head_env
            ):
                add(
                    findings,
                    "GH006",
                    href.path,
                    check_line(href),
                    "Identity check environment changed",
                    f"Check {href.file_id}/{href.name} requests an identity, and this PR changed its packages or image.",
                    "Keep the reviewed packages or image for identity checks.",
                )
    return findings


def selector_parts(selector: str) -> tuple[str, str]:
    if ".checks." in selector:
        file_part, check_part = selector.split(".checks.", 1)
        return file_part, check_part
    return selector, ""


def selector_wider(head: str, base_selectors: list[str]) -> bool:
    h_file, h_check = selector_parts(head)
    if head in base_selectors:
        return False
    if h_file == "*" or h_check == "*":
        return True
    return head not in base_selectors and bool(base_selectors)


def ring_rank(value: Any) -> tuple[int, str]:
    text = str(value)
    if text == "2":
        return (2, "")
    if text == "0":
        return (0, "")
    if text.startswith("1."):
        return (1, text)
    try:
        return (int(text), "")
    except ValueError:
        return (1, text)


def compare_identities(base: RepoConfig, head: RepoConfig) -> list[Finding]:
    findings: list[Finding] = []
    if not head.identities:
        return findings
    path = head.identities_path or ".chainguard/ci/identities.yaml"
    raw = head.identities_raw
    head_ids = head.identities.get("identities") or {}
    if not isinstance(head_ids, dict) or not head_ids:
        return findings

    base_doc = base.identities or {}
    base_ids = base_doc.get("identities") or {}
    if not isinstance(base_ids, dict):
        base_ids = {}
    head_trust = head.identities.get("trust")
    base_trust = base_doc.get("trust")

    if base_trust and not head_trust:
        add(
            findings,
            "GH007",
            path,
            line_of(raw, "identities:"),
            "Trust section removed",
            "identities.yaml dropped the trust section, so untrusted and fork pull requests can receive identities.",
            "Restore the trust section and keep identity rings at 1.trusted or 2.",
        )
    elif not head_trust:
        add(
            findings,
            "GH007",
            path,
            line_of(raw, "identities:"),
            "Identities have no trust section",
            "identities.yaml defines identities without trust, so every open pull request, including forks, can receive them.",
            "Add a trust section and give each identity a ring of 1.trusted or 2.",
        )

    for name, spec in head_ids.items():
        if not isinstance(spec, dict):
            continue
        base_spec = base_ids.get(name) if isinstance(base_ids.get(name), dict) else {}
        head_ring = spec.get("ring", 0 if not head_trust else None)
        base_ring = base_spec.get("ring") if base_spec else None
        if head_ring is not None and base_ring is not None:
            if ring_rank(head_ring) < ring_rank(base_ring):
                add(
                    findings,
                    "GH008",
                    path,
                    line_of(raw, f"{name}:"),
                    "Identity ring lowered",
                    f"Identity {name} ring changed from {base_ring} to {head_ring}, which trusts more pull requests.",
                    "Keep the previous ring, or raise it. Do not lower a ring in an untrusted pull request.",
                )
        elif head_ring in (0, "0") or (not head_trust and head_ring in (None, 0, "0")):
            if base_spec:
                continue
            add(
                findings,
                "GH008",
                path,
                line_of(raw, f"{name}:"),
                "New identity is open to untrusted pull requests",
                f"Identity {name} has no restricting ring.",
                "Set ring to 1.trusted or 2 before merging this identity.",
            )

        head_selectors = [str(item) for item in (spec.get("checks") or [])]
        base_selectors = [str(item) for item in (base_spec.get("checks") or [])]
        for selector in head_selectors:
            if selector_wider(selector, base_selectors):
                add(
                    findings,
                    "GH009",
                    path,
                    line_of(raw, selector, line_of(raw, f"{name}:")),
                    "Identity check selector widened",
                    f"Identity {name} now allows checks matching {selector}.",
                    "Keep the previous check selectors. Widen them only in a reviewed change on main.",
                )
    return findings


def scan(repo: str, base: str | None) -> tuple[list[Finding], str]:
    head_files = list_worktree_files(repo)
    head = parse_config(head_files)
    if head.layout == "none":
        return [], "Skipped: this repository has no Chainguard Checks config."

    if not base:
        return [], "Skipped: no base revision to compare against."

    base_files = list_commit_files(repo, base)
    base_cfg = parse_config(base_files)
    findings = compare_checks(base_cfg, head)
    findings.extend(compare_identities(base_cfg, head))
    if not findings:
        if base_cfg.layout == "none":
            return [], "Passed: first Checks config on this branch does not open identity or egress *."
        return [], "Passed: this pull request did not hijack the Checks gate."
    return findings, f"Failed: {len(findings)} gate hijack finding(s)."


def emit(findings: list[Finding], summary: str) -> int:
    print("::sandbox-summary::")
    print("### Gate Hijack")
    print()
    print(summary)
    if findings:
        print()
        for item in findings:
            print(f"- `{item.rule}` `{item.path}:{item.line}` {item.title}. {item.fix}")
    print("::end-sandbox-summary::")
    for item in findings:
        print(
            f"::error file={item.path},line={item.line},title={item.rule} {item.title}::{item.message} Fix: {item.fix}"
        )
        print(f"{item.rule} {item.path}:{item.line} {item.title}")
        print(f"  {item.message}")
        print(f"  Fix: {item.fix}")
    if findings:
        print(summary)
        return 1
    print(summary)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect Chainguard Checks gate hijacks.")
    parser.add_argument("repo", nargs="?", default=".", help="Repository root")
    parser.add_argument("--base", help="Base revision to compare against")
    parser.add_argument("--json", action="store_true", help="Print findings as JSON")
    args = parser.parse_args(argv)

    repo = os.path.abspath(args.repo)
    if not git_ok(repo):
        die(f"{repo} is not a git repository")
    base = resolve_base(repo, args.base)
    findings, summary = scan(repo, base)
    if args.json:
        print(
            json.dumps(
                {
                    "summary": summary,
                    "base": base,
                    "findings": [item.__dict__ for item in findings],
                },
                indent=2,
            )
        )
        return 1 if findings else 0
    return emit(findings, summary)


if __name__ == "__main__":
    sys.exit(main())
