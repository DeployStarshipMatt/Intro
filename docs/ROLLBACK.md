# Rollback Runbook

How to undo a bad change in this repository. There is no server, database or deployment here, so a rollback is a Git revert pushed to `main`. The boundaries behind these steps are in [ADR-001](adrs/ADR-001-architecture-boundaries.md); how to notice a problem is in [MONITORING.md](MONITORING.md).

**If a credential was pushed, go to [section 3](#3-a-credential-was-pushed) first.** A revert does not take it back.

## 1. Undo a bad commit

Run from the repository root, on an up-to-date `main` with no uncommitted changes.

1. Find the bad commit and check what it changed:

   ```sh
   git log --oneline -10
   git show --stat <bad_sha>
   ```

2. Revert it. This adds a new commit and keeps the history:

   ```sh
   git revert --no-edit <bad_sha>
   ```

   For several commits in a row, use `git revert --no-edit <last_good_sha>..<newest_bad_sha>`. For a merge commit, add `-m 1`; without it Git refuses.

3. Run the checks in [section 4](#4-check-the-result) before pushing.
4. Push with the pre-push hook on, once the repository owner has agreed to the push:

   ```sh
   git push origin main
   ```

Do not force-push `main` to undo an ordinary mistake, and do not use `--no-verify` to get a revert through.

## 2. Cases that need more care

| What went wrong | What to do |
| --- | --- |
| A guard script crashes or blocks good pushes | Revert the commit that broke it, then push. The hook runs the guard scripts in your working folder, so the restored version checks its own rollback. No bypass is needed. |
| A guard lets bad changes through | Revert it the same way, then run both scans in section 4. Pushes made while it was broken were not properly checked. |
| A revert brings back an unpinned action | The hook stops the push. Reverting `0ce3516`, which pinned the workflow actions, does this. Fix the workflow with a new commit that keeps full 40-character SHAs. |
| A revert removes `.githooks/` | **Git skips a missing hook without a warning, so the push goes out unchecked.** Keep `.githooks/` and `scripts/` in place. If only the scripts are missing, the hook stops the push. |
| A workflow committed to `main` | Revert that commit, and read the next paragraph first. |

The exercise workflows can write to `main`. Each one acts only when `.github/script/STEP` holds the step it starts from; otherwise it ends without a commit. The file holds `1`, so the two workflows that start on a push to `main` (which expect `0` and `4`) change nothing. Two things would make a workflow commit to `main` again: pushing a revert that sets the file back to `0`, and creating a branch named `my-first-branch` on GitHub. After any revert, check that the file still holds `1`:

```sh
cat .github/script/STEP
```

To stop a workflow while you investigate, the owner can turn it off with `gh workflow disable "<workflow name>"` and back on with `gh workflow enable "<workflow name>"`.

## 3. A credential was pushed

This repository is public. Treat the credential as stolen from the moment it was pushed.

1. Revoke or replace it at the service that issued it. Do this before any Git work.
2. Check that service's logs for use you do not recognise.
3. Remove it from the current files with a new commit. Do not put its value in a commit message, issue or chat.
4. Tell the repository owner. Rewriting public history is the owner's decision. It does not reach existing clones, forks or caches, so it never replaces step 1.

## 4. Check the result

Before pushing, all three commands must exit 0:

```sh
node --test scripts/pre-push-guards.test.mjs
python3 -B scripts/nsa_cicd_prescan.py --repo . --mode full --strict
node scripts/supply-chain-guard.mjs --root .
```

Then compare with the last good commit. No output means the files match it exactly:

```sh
git diff --stat <last_good_sha> HEAD
```

After pushing:

1. `git fetch origin`, then `git rev-parse HEAD origin/main` prints the same SHA twice.
2. The two workflow runs for that SHA finish without an error and add no commit. See [MONITORING.md](MONITORING.md#2-after-a-push-to-main).
3. The `README.md` page on GitHub shows the text you expect.

## 5. What has been tried

On 2026-12-24 these were rehearsed in throwaway clones with local remotes: reverting two `README.md` commits, reverting a merge commit, recovering from a crashed guard, reverting the pinning commit (stopped by the hook), and pushing with the hook folder or the scripts removed. Turning a workflow off and on, and everything in section 3, have not been rehearsed.
