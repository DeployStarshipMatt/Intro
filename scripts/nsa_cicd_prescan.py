#!/usr/bin/env python3
"""NSA / CISA CI/CD & Supply-Chain Pre-Scan Gate (Pure Python 3 Stdlib)."""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

SKIP_DIRS = {
    ".git", "node_modules", ".next", "dist", "build", "out", "__pycache__",
    ".venv", "venv", "coverage", "Library", "Temp", "Obj", ".worktrees", ".turbo",
}

SCAN_CODE_EXTS = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".php", ".jsp",
    ".go", ".rs", ".sh", ".bash", ".ps1",
}

_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_PERMISSIONS_KEY_RE = re.compile(r"^\s*permissions\s*:", re.M)
_PERMISSIONS_WRITE_ALL_RE = re.compile(r"^\s*permissions\s*:\s*write-all\b", re.M)
_RUN_KEY_RE = re.compile(r"^(\s*(?:-\s+)?)run:\s*")
_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?")
_UNTRUSTED_CTX_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|review|pages|head_commit)\.(?:title|body|name|label|message|head_ref|login)[^}]*\}\}"
    r"|\$\{\{\s*github\.head_ref\s*\}\}"
)
_SECRET_RE = re.compile(
    r"(?:\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bsk_live_[A-Za-z0-9]{16,}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)
_WEBSHELL_RE = re.compile(
    r"(?:\beval\s*\(\s*(?:atob|base64_decode|str_rot13|gzinflate|gzuncompress)\s*\("
    r"|\beval\s*\(\s*Buffer\.from\([^)]*['\"]base64['\"]\)"
    r"|Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter"
    r"|\b(?:eval|system|passthru|shell_exec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b"
    r"|\b(?:execSync|exec)\s*\(\s*(?:req\.(?:query|body|params)|`[^`]*\$\{req\.(?:query|body|params))"
    r"|(?:curl|wget)\s+[^\n|]*\|\s*(?:ba)?sh\b)",
    re.I,
)
_OBSOLETE_TLS_RE = re.compile(
    r"(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?"
    r"|rejectUnauthorized\s*:\s*false\b"
    r"|InsecureSkipVerify\s*:\s*true\b"
    r"|\bverify\s*=\s*False\b"
    r"|PROTOCOL_SSLv[23]|PROTOCOL_TLSv1(?:_1)?\b"
    r"|MinVersion\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)\b)",
    re.I,
)


def _is_test_fixture(rel: str) -> bool:
    low = rel.lower()
    if low.startswith(("tests/", "test/")):
        return True
    name = low.rsplit("/", 1)[-1]
    if name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py")):
        return True
    return any(tok in low for tok in ("__tests__", "/tests/", "/test/", ".test.", ".spec.", "fixtures/", "examples/", "/runs/", "/probes/"))


def _digest(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8", "replace")).hexdigest()


def _evidence(lines: list[str], pattern: str) -> list[str]:
    """Digests of the lines behind a whole-file finding, so a changed line can be told from an old one."""
    return [_digest(line) for line in lines if re.search(pattern, line)]


def scan_github_workflows(repo: Path) -> list[dict]:
    findings: list[dict] = []
    wf_dir = repo / ".github" / "workflows"
    if not wf_dir.is_dir():
        return findings

    for yml in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
        rel = str(yml.relative_to(repo)).replace("\\", "/")
        lines = yml.read_text(encoding="utf-8", errors="ignore").splitlines()
        full_txt = "\n".join(lines)

        if not _PERMISSIONS_KEY_RE.search(full_txt):
            findings.append({
                "ruleId": "NSA-GHA-02",
                "severity": "high",
                "file": rel,
                "line": 1,
                "message": "Workflow missing explicit least-privilege `permissions:` block.",
                "evidence": [],
            })
        elif _PERMISSIONS_WRITE_ALL_RE.search(full_txt):
            findings.append({
                "ruleId": "NSA-GHA-02",
                "severity": "critical",
                "file": rel,
                "line": 1,
                "message": "Workflow grants broad `permissions: write-all`; scope tokens strictly per job.",
                "evidence": _evidence(lines, r"^\s*permissions\s*:\s*write-all\b"),
            })

        has_pr_target = bool(re.search(r"^\s*pull_request_target\s*:", full_txt, re.M))
        checks_out_pr_head = bool(re.search(r"github\.event\.pull_request\.head\.", full_txt))
        if has_pr_target and checks_out_pr_head:
            findings.append({
                "ruleId": "NSA-GHA-03",
                "severity": "critical",
                "file": rel,
                "line": 1,
                "message": "Poisoned Pipeline Execution risk: `pull_request_target` checks out untrusted PR head ref.",
                "evidence": _evidence(lines, r"^\s*pull_request_target\s*:|github\.event\.pull_request\.head\."),
            })

        in_run_block = False
        run_indent = 0
        for idx, line in enumerate(lines, 1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if stripped.startswith("#"):
                continue

            m_use = _USES_RE.match(line)
            if m_use:
                ref = m_use.group(1)
                if not ref.startswith("./") and "@" in ref:
                    action_name, tag = ref.rsplit("@", 1)
                    if not _SHA40_RE.match(tag):
                        findings.append({
                            "ruleId": "NSA-GHA-01",
                            "severity": "high",
                            "file": rel,
                            "line": idx,
                            "message": f"Third-party action `{action_name}@{tag}` is not pinned to a 40-char commit SHA.",
                        })

            m_run = _RUN_KEY_RE.match(line)
            if m_run:
                in_run_block = bool(re.match(r"^\s*(?:-\s+)?run:\s*(?:[|>][+-]?\d*[+-]?)?\s*(?:#.*)?$", line))
                run_indent = len(m_run.group(1))
                if _UNTRUSTED_CTX_RE.search(line):
                    findings.append({
                        "ruleId": "NSA-GHA-04",
                        "severity": "critical",
                        "file": rel,
                        "line": idx,
                        "message": "Untrusted GitHub event context interpolated directly in `run:`; pass via `env:` instead.",
                    })
                continue

            if in_run_block:
                if stripped and indent <= run_indent:
                    in_run_block = False
                elif _UNTRUSTED_CTX_RE.search(line):
                    findings.append({
                        "ruleId": "NSA-GHA-04",
                        "severity": "critical",
                        "file": rel,
                        "line": idx,
                        "message": "Untrusted GitHub event context interpolated inside multiline `run:` block; bind via `env:`.",
                    })

    return findings


_GIT_ENV_STRIP = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_PREFIX",
})


def _clean_git_env() -> dict[str, str]:
    """Return process env without git-repository overrides so hooks cannot redirect check-ignore."""
    return {k: v for k, v in os.environ.items() if k.upper() not in _GIT_ENV_STRIP}


def _git_ignored_paths(repo: Path, rel_paths: list[str]) -> set[str]:
    """Return the subset of ``rel_paths`` ignored by git (fail-closed to empty set on error)."""
    if not rel_paths or not (repo / ".git").exists():
        return set()
    try:
        payload = b"\0".join(os.fsencode(p) for p in rel_paths) + b"\0"
        proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-C", str(repo), "check-ignore", "-z", "--stdin"],
            input=payload,
            capture_output=True,
            timeout=5,
            check=False,
            env=_clean_git_env(),
        )
        if proc.returncode != 0:
            return set()
        return {os.fsdecode(part).replace("\\", "/") for part in proc.stdout.split(b"\0") if part}
    except (OSError, subprocess.SubprocessError):
        return set()


def _is_git_ignored_dir(repo: Path, rel_name: str) -> bool:
    return rel_name.replace("\\", "/") in _git_ignored_paths(repo, [rel_name])


def scan_code_and_supply_chain(repo: Path, *, mode: str = "full") -> list[dict]:
    findings: list[dict] = []
    repo_resolved = repo.resolve()
    top_workspaces = repo_resolved / "workspaces"
    skip_top_workspaces = top_workspaces.is_dir() and _is_git_ignored_dir(repo_resolved, "workspaces")
    for root, dirs, files in os.walk(repo_resolved):
        cur = Path(root)
        at_root = cur == repo_resolved
        ignored_ws_entries: set[str] = set()
        rel_cur = ""
        in_top_workspaces = not skip_top_workspaces and (cur == top_workspaces or top_workspaces in cur.parents)
        if in_top_workspaces:
            rel_cur = cur.relative_to(repo_resolved).as_posix()
            candidates = [f"{rel_cur}/{name}" for name in (*dirs, *files)]
            ignored_ws_entries = _git_ignored_paths(repo_resolved, candidates)
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in SKIP_DIRS
            and not d.startswith(".")
            and not (at_root and skip_top_workspaces and d == "workspaces")
            and not (ignored_ws_entries and f"{rel_cur}/{d}" in ignored_ws_entries)
            and not (cur / d / ".git").exists()
        )
        # Ensure .github directory stays walked when searching manifests, handled above; skip hidden except .github
        for fn in sorted(files):
            if ignored_ws_entries and f"{rel_cur}/{fn}" in ignored_ws_entries:
                continue
            fp = cur / fn
            rel = str(fp.relative_to(repo_resolved)).replace("\\", "/")

            if fn == "package.json":
                try:
                    pkg = json.loads(fp.read_text(encoding="utf-8", errors="ignore"))
                except Exception:
                    pkg = {}
                scripts = pkg.get("scripts") if isinstance(pkg, dict) else {}
                if isinstance(scripts, dict):
                    for hook in ("preinstall", "postinstall", "install"):
                        cmd = str(scripts.get(hook) or "")
                        if cmd and re.search(r"(?:curl|wget|powershell|iwr|bash\s+-c|sh\s+-c|node\s+-e)", cmd, re.I):
                            findings.append({
                                "ruleId": "NSA-SUP-01",
                                "severity": "critical",
                                "file": rel,
                                "line": 1,
                                "message": f"Suspicious lifecycle script `{hook}` runs external shell/download command.",
                                "evidence": [_digest(cmd)],
                            })
                has_lock = any((fp.parent / lf).is_file() for lf in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock"))
                if isinstance(pkg, dict) and (pkg.get("dependencies") or pkg.get("devDependencies")) and not has_lock and mode in ("pr", "full"):
                    findings.append({
                        "ruleId": "NSA-SUP-01",
                        "severity": "medium",
                        "file": rel,
                        "line": 1,
                        "message": "package.json declares dependencies without a companion lockfile.",
                        "evidence": [],
                    })
                continue

            if fp.suffix not in SCAN_CODE_EXTS:
                continue
            if _is_test_fixture(rel) or rel == "scripts/nsa_cicd_prescan.py" or "nsa_cicd_prescan.py" in rel:
                continue

            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            for idx, line in enumerate(text.splitlines(), 1):
                if _is_secret_line(line):
                    findings.append({
                        "ruleId": "NSA-SEC-01",
                        "severity": "critical",
                        "file": rel,
                        "line": idx,
                        "message": "Potential credential literal or PEM private key detected.",
                    })
                if _WEBSHELL_RE.search(line):
                    if fp.suffix == ".py" and ("remediation" in line or '"detail":' in line or "curl -" in line and "`curl" in line):
                        pass
                    else:
                        findings.append({
                            "ruleId": "NSA-WS-01",
                            "severity": "critical",
                            "file": rel,
                            "line": idx,
                            "message": "Potential obfuscated dropper or web-shell execution pattern (NSA-WS-01).",
                        })
                if _OBSOLETE_TLS_RE.search(line):
                    findings.append({
                        "ruleId": "NSA-TLS-01",
                        "severity": "high",
                        "file": rel,
                        "line": idx,
                        "message": "Obsolete TLS version or disabled certificate verification detected (NSA-TLS-01).",
                    })

    return findings


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []


def _unchanged_lines(old: list[str], new: list[str]) -> dict[int, int]:
    """Map each line number of ``new`` that was not added or changed to its line number in ``old`` (from 1)."""
    head = 0
    while head < min(len(old), len(new)) and old[head] == new[head]:
        head += 1
    tail = 0
    while tail < min(len(old), len(new)) - head and old[-1 - tail] == new[-1 - tail]:
        tail += 1
    same = {i: i for i in range(1, head + 1)}
    same.update({len(new) - i: len(old) - i for i in range(tail)})
    matcher = difflib.SequenceMatcher(None, old[head:len(old) - tail], new[head:len(new) - tail], autojunk=False)
    for block in matcher.get_matching_blocks():
        for i in range(block.size):
            same[head + block.b + i + 1] = head + block.a + i + 1
    return same


def split_by_baseline(findings: list[dict], repo: Path, baselines: list[Path], *, mode: str) -> tuple[list[dict], list[dict]]:
    """Split ``findings`` into (new, old).

    A line finding is old when a baseline has the same finding on the same, unchanged line. A whole-file finding
    is old when a baseline has it too and none of the lines behind it were added or changed.
    """
    old_ids: set[int] = set()
    for base in baselines:
        base_findings = scan_github_workflows(base) + scan_code_and_supply_chain(base, mode=mode)
        by_line = {(f["ruleId"], f["file"], f["line"]) for f in base_findings if "evidence" not in f}
        whole_file = {(f["ruleId"], f["file"], f["message"]): Counter(f["evidence"]) for f in base_findings if "evidence" in f}
        line_maps: dict[str, dict[int, int]] = {}
        for idx, f in enumerate(findings):
            rel = f["file"]
            if "evidence" in f:
                known = whole_file.get((f["ruleId"], rel, f["message"]))
                if known is not None and not Counter(f["evidence"]) - known:
                    old_ids.add(idx)
                continue
            if rel not in line_maps:
                line_maps[rel] = _unchanged_lines(_read_lines(base / rel), _read_lines(repo / rel))
            if (f["ruleId"], rel, line_maps[rel].get(f["line"])) in by_line:
                old_ids.add(idx)
    new = [f for i, f in enumerate(findings) if i not in old_ids]
    return new, [f for i, f in enumerate(findings) if i in old_ids]


def _is_secret_line(line: str) -> bool:
    return bool(_SECRET_RE.search(line)) and "EXAMPLE" not in line and "REDACTED" not in line


def scan_patch_for_secrets(patch: bytes, repo: Path) -> list[dict]:
    """Find credentials that an outgoing commit adds and a later one removes; the push would still publish them.

    ``patch`` is ``git log -p --cc`` output. Lines still present in ``repo`` are left to the normal scan.
    """
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    rel = ""
    in_header = False
    width = 1
    for raw in patch.split(b"\n"):
        line = raw.decode("utf-8", "replace")
        if line.startswith("diff --"):
            in_header, rel = True, ""
        elif in_header and line.startswith("+++ "):
            rel = line[4:].rstrip("\t").strip('"')
            rel = rel[2:] if rel.startswith("b/") else ""
        elif line.startswith("@@"):
            in_header = False
            width = len(line) - len(line.lstrip("@")) - 1
        elif not in_header and rel and line[:width] == "+" * width:
            text = line[width:].rstrip("\r")
            if Path(rel).suffix not in SCAN_CODE_EXTS or _is_test_fixture(rel) or not _is_secret_line(text):
                continue
            if (rel, text) in seen or text in _read_lines(repo / rel):
                continue
            seen.add((rel, text))
            findings.append({
                "ruleId": "NSA-SEC-01",
                "severity": "critical",
                "file": rel,
                "line": 0,
                "message": "Credential added by an outgoing commit and removed later; rewrite that commit, then rotate the credential.",
            })
    return findings


def _rim_targets(repo: Path) -> list[Path]:
    targets: list[Path] = []
    for pat in (
        ".github/workflows/*.yml",
        ".github/workflows/*.yaml",
        "scripts/nsa_cicd_prescan.py",
        "scripts/supply-chain-guard.mjs",
        ".githooks/pre-push",
        "package-lock.json",
        "pyproject.toml",
    ):
        targets.extend(sorted(repo.glob(pat)))
    return [p for p in targets if p.is_file()]


def _is_safe_rim_relpath(rel: object) -> bool:
    if not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel:
        return False
    p = Path(rel)
    if not p.parts or p.is_absolute() or ".." in p.parts:
        return False
    return True


def generate_rim(repo: Path, out_path: Path) -> dict:
    repo_root = repo.resolve()
    entries = {}
    for fp in _rim_targets(repo_root):
        try:
            resolved_fp = fp.resolve()
        except OSError:
            continue
        if not resolved_fp.is_relative_to(repo_root):
            continue
        rel = fp.relative_to(repo_root).as_posix()
        entries[rel] = hashlib.sha256(resolved_fp.read_bytes()).hexdigest()
    manifest = {"schemaVersion": "1.0", "algorithm": "sha256", "files": entries}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def verify_rim(repo: Path, rim_path: Path) -> list[dict]:
    findings: list[dict] = []
    manifest_name = rim_path.name or str(rim_path)
    if not rim_path.is_file():
        return [{
            "ruleId": "NSA-RIM-01",
            "severity": "critical",
            "file": manifest_name,
            "line": 1,
            "message": "RIM manifest is missing or not a regular file.",
        }]
    try:
        data = json.loads(rim_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return [{
            "ruleId": "NSA-RIM-01",
            "severity": "critical",
            "file": manifest_name,
            "line": 1,
            "message": "RIM manifest is unreadable or not valid JSON.",
        }]
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        return [{
            "ruleId": "NSA-RIM-01",
            "severity": "critical",
            "file": manifest_name,
            "line": 1,
            "message": "Malformed RIM manifest.",
        }]
    algo = data.get("algorithm")
    if algo is not None and algo != "sha256":
        return [{
            "ruleId": "NSA-RIM-01",
            "severity": "critical",
            "file": manifest_name,
            "line": 1,
            "message": "Unsupported RIM hash algorithm; expected sha256.",
        }]
    expected = data["files"]
    repo_root = repo.resolve()
    for rel, exp_sha in sorted(expected.items()):
        if not _is_safe_rim_relpath(rel):
            findings.append({
                "ruleId": "NSA-RIM-01",
                "severity": "critical",
                "file": rel if isinstance(rel, str) else manifest_name,
                "line": 1,
                "message": "RIM entry path is invalid or escapes the repository root.",
            })
            continue
        if not isinstance(exp_sha, str) or not _SHA64_RE.match(exp_sha):
            findings.append({
                "ruleId": "NSA-RIM-01",
                "severity": "critical",
                "file": rel,
                "line": 1,
                "message": "Invalid SHA-256 digest in RIM manifest.",
            })
            continue
        fp = repo_root / rel
        try:
            resolved_fp = fp.resolve()
        except OSError:
            findings.append({
                "ruleId": "NSA-RIM-01",
                "severity": "critical",
                "file": rel,
                "line": 1,
                "message": "Protected file recorded in RIM cannot be resolved.",
            })
            continue
        if not resolved_fp.is_relative_to(repo_root):
            findings.append({
                "ruleId": "NSA-RIM-01",
                "severity": "critical",
                "file": rel,
                "line": 1,
                "message": "RIM entry resolves outside the repository root.",
            })
            continue
        if not resolved_fp.is_file():
            findings.append({
                "ruleId": "NSA-RIM-01",
                "severity": "critical",
                "file": rel,
                "line": 1,
                "message": "Protected file recorded in RIM is missing.",
            })
            continue
        try:
            actual = hashlib.sha256(resolved_fp.read_bytes()).hexdigest()
        except OSError:
            findings.append({
                "ruleId": "NSA-RIM-01",
                "severity": "critical",
                "file": rel,
                "line": 1,
                "message": "Protected file recorded in RIM cannot be read.",
            })
            continue
        if actual != exp_sha.lower():
            findings.append({
                "ruleId": "NSA-RIM-01",
                "severity": "critical",
                "file": rel,
                "line": 1,
                "message": f"SHA-256 mismatch against RIM baseline ({actual[:12]} != {exp_sha.lower()[:12]}).",
            })
    return findings


def run_prescan(
    repo: Path,
    *,
    mode: str = "full",
    rim_path: Path | None = None,
    baselines: list[Path] | None = None,
    patch: bytes = b"",
) -> dict:
    findings = scan_github_workflows(repo) + scan_code_and_supply_chain(repo, mode=mode)
    older: list[dict] = []
    if baselines:
        findings, older = split_by_baseline(findings, repo, baselines, mode=mode)
    findings.extend(scan_patch_for_secrets(patch, repo))
    if rim_path is not None:
        findings.extend(verify_rim(repo, rim_path))
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.get("severity", "medium")
        by_sev[sev] = by_sev.get(sev, 0) + 1
    status = "FAIL" if (by_sev["critical"] > 0 or by_sev["high"] > 0) else ("WARN" if by_sev["medium"] > 0 else "PASS")
    return {
        "schemaVersion": "1.0",
        "mode": mode,
        "status": status,
        "findingCount": len(findings),
        "severityCounts": by_sev,
        "olderFindingCount": len(older),
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="NSA/CISA CI/CD & Supply-Chain Pre-Scan Gate")
    ap.add_argument("--repo", default=".", help="Repository root path")
    ap.add_argument("--mode", choices=("pre-push", "pr", "full"), default="full")
    ap.add_argument("--strict", action="store_true", help="Exit non-zero on critical or high findings")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    ap.add_argument("--generate-rim", default="", help="Write Reference Integrity Manifest JSON and exit")
    ap.add_argument("--verify-rim", default="", help="Optional RIM manifest JSON path to verify")
    ap.add_argument("--baseline", action="append", default=[], metavar="DIR",
                    help="Earlier copy of the repository; findings it already has are only counted (repeatable)")
    ap.add_argument("--outgoing-patch", default="", metavar="FILE",
                    help="`git log -p --cc` output of the commits being pushed, checked for credentials")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    baselines = [Path(b).resolve() for b in args.baseline]
    for folder in (repo, *baselines):
        if not folder.is_dir():
            ap.error(f"not a directory: {folder}")
    if args.generate_rim:
        rim = generate_rim(repo, (repo / args.generate_rim).resolve() if not Path(args.generate_rim).is_absolute() else Path(args.generate_rim))
        if args.json:
            print(json.dumps(rim, indent=2))
        else:
            print(f"Generated RIM manifest covering {len(rim['files'])} critical files.")
        return 0

    rim_path = Path(args.verify_rim).resolve() if args.verify_rim else None
    patch = b""
    if args.outgoing_patch:
        patch_path = Path(args.outgoing_patch).resolve()
        if not patch_path.is_file():
            ap.error(f"not a file: {patch_path}")
        patch = patch_path.read_bytes()
    report = run_prescan(repo, mode=args.mode, rim_path=rim_path, baselines=baselines, patch=patch)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"NSA/CISA Pre-Scan [{report['mode']}] -> {report['status']} (findings={report['findingCount']}, counts={report['severityCounts']})")
        for f in report["findings"][:30]:
            print(f"  [{f['severity'].upper()}] {f['ruleId']} {f['file']}:{f['line']} - {f['message']}")
        if report["olderFindingCount"]:
            print(f"  {report['olderFindingCount']} older finding(s) outside the added or changed lines (not blocking).")

    if args.strict and report["status"] == "FAIL":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
