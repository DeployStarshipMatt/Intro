# Monitoring

What to watch in this repository, and what to do when something looks wrong. There is no running service here: no health endpoint, error tracker, uptime check or on-call rota. **Nothing in this repository sends an alert**, so these checks happen only when someone runs them.

Commands that start with `gh` need the GitHub CLI, signed in. Run everything from the repository root.

## 1. Signals

| Signal | Where it shows | Healthy | If not |
| --- | --- | --- | --- |
| Pre-push hook is on | `git config core.hooksPath` | Prints `.githooks`, unless your own hook calls it | Turn it on, as in `AGENTS.md` section 2 |
| Pre-push result | Output of `git push` | Both guards print `PASS` | Fix the finding; do not bypass the hook |
| Full scan of `main` | Section 3 | Both scans exit 0 | A finding got past the hook: fix it, or see [ROLLBACK.md](ROLLBACK.md) |
| Workflow runs | Section 2 | Finished without an error | Read the log with `gh run view <run_id> --log-failed` |
| Commits by a workflow | Section 2 | Only `e325155`, from the original exercise | Follow [ROLLBACK.md section 2](ROLLBACK.md#2-cases-that-need-more-care) |

## 2. After a push to `main`

A push to `main` starts two leftover exercise workflows: `Step 0, Start` and `Step 4, Merge your pull request`. Check how they ended:

```sh
gh run list --branch main --limit 4
```

**A green run does not mean the guards passed.** No workflow runs the guards or the tests. The runs show only that the exercise steps ended without an error.

Both workflows can write to the repository but should add no commit. To confirm:

```sh
git fetch origin
git log --oneline --author=github-actions origin/main
```

## 3. Routine check

Do this after changing `scripts/`, `.githooks/` or `.github/`, and after any push made from a clone where the hook was off. Start from an up-to-date `main`.

```sh
node --test scripts/pre-push-guards.test.mjs
python3 -B scripts/nsa_cicd_prescan.py --repo . --mode full --strict
node scripts/supply-chain-guard.mjs --root .
```

Keep `--strict`: without it the pre-scan exits 0 even when it prints `FAIL`. Since `0ce3516` pinned the workflow actions, the expected result is zero findings. Older text that mentions ten known findings describes the state before that commit.

## 4. What these checks miss

- A clone without the hook, or a push with `--no-verify`, sends commits that nothing has checked.
- The credential check reads code files only. Read Markdown, JSON, YAML and `.env` changes yourself before pushing.
- Medium findings are printed but do not stop a push.

The full list is under "Known limits" in [ADR-001](adrs/ADR-001-architecture-boundaries.md).

## 5. Reporting a problem

Tell the repository owner which commit, which check and what it printed. If a credential is involved, say which file and which service, never the value, and do not open a public issue. Start with [ROLLBACK.md section 3](ROLLBACK.md#3-a-credential-was-pushed).

If this repository ever gains a server, a scheduled job or an automatic alert, update this page in the same change.
