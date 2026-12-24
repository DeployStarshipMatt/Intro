# ADR-001: Architecture and Trust Boundaries

- **Status:** Accepted
- **Date:** 2026-12-24
- **Owner:** Repository owner

This record writes down boundaries the code already has. It does not introduce new behaviour.

## Context

The repository is a public GitHub profile page. It also carries two security scripts and a Git hook that runs them before a push. It has no server, database, user accounts or deployment, so the usual tenant and sign-in rules do not apply. What needs protecting is:

- **The public history.** Anything pushed can be copied at once, and deleting it later does not take it back.
- **The push itself.** The hook is the only automated security check. No GitHub Actions workflow runs the guards.
- **The workflow token.** Five workflows left over from a GitHub Skills exercise have `contents: write`.

| Part | Role | Trusts |
| --- | --- | --- |
| `.githooks/pre-push` | Exports the pushed commits and runs both guards | Local Git, `python3`, `node`, and the guard scripts in the working folder |
| `scripts/nsa_cicd_prescan.py` | Checks workflows, code and outgoing patches | Nothing it scans |
| `scripts/supply-chain-guard.mjs` | Checks `package.json` install scripts and font files | Nothing it scans |
| `.github/workflows/` | Exercise automation on GitHub | Actions referenced by tag, not by commit |

## Decision

1. **Fail closed.** The hook stops the push when a script or runtime is missing, a guard crashes, Git cannot read the commits, or a guard reports a new critical or high finding. Medium pre-scan findings are printed but do not stop it.
2. **Check what is sent.** The hook scans an export of the pushed commit, not the working folder.
3. **Block new findings, count old ones.** Findings the remote already has are printed as a count and do not stop a push.
4. **No dependencies.** The guards use only the Python standard library and Node.js built-ins, so the security check brings no supply chain of its own.
5. **Read, never run.** The guards treat scanned files as data. A credential finding names the file, never the value.
6. **Least privilege in workflows.** New or changed workflow lines pin actions to a 40-character commit SHA, and every workflow declares its `permissions`.

## Known limits

- The hook is off until each clone turns it on, and `git push --no-verify` skips it. It guards against mistakes, not against someone who means to bypass it.
- The credential check reads code files only (`SCAN_CODE_EXTS` in the pre-scan). A credential in Markdown, JSON, YAML an `.env` file or a test file is not reported.
- Commits below the tip of a push are checked for credentials only. Another kind of problem that is added and then removed within one push is not reported.
- The ten action references in the exercise workflows are still tags (`actions/checkout@v2`, `skills/action-update-step@v1`). The full pre-scan reports each as a high finding.
- `--verify-rim` with a path that does not exist reports no finding. The test suite does not cover `--generate-rim` or `--verify-rim`, so do not rely on them as a gate.

## Consequences

- A change in guard behaviour needs a test in `scripts/pre-push-guards.test.mjs`, which runs real pushes against throwaway local remotes.
- Adding a third-party package to a guard, letting an error pass, or adding a server, database or deployment needs a new record that replaces this one.
- To undo a bad guard change, revert its commit. There is no deployed service to roll back.
