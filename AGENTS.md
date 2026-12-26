# Project instructions

- Keep the starter page minimal. Add application routes, data, and interactions when the project requires them.
- Use `cmd/server` for the process entry point, `internal/http` for routing and HTTP behavior, and `internal/views` for server-rendered templ layouts and pages.
- Edit `.templ` sources and regenerate their checked-in Go files with `make generate`. Run `make fmt` before committing source changes.
- Reuse the components under `components` and the semantic values in `assets/css/tokens.css`. Run `make css` with the pinned Tailwind CLI when utility classes change. Keep served assets local.
- Add registry components with `make component NAME="card table"`; see the README for the full workflow. Prefer local components and do not overwrite customized sources without review. For manually edited component JavaScript, run `go tool shadcn-templ bundle` and keep generated browser assets in sync.
- Render normal HTML first. Use the existing Datastar adapter for patch responses and load extensions on pages that use them. Preserve the document nonce and strict Content Security Policy.
- Run `make test` for source changes and `make test-e2e` for startup, route, or embedded asset changes. Use Chromium when checking Datastar or interactive component behavior.
- Follow the README when changing the module path, project title, or environment configuration.

## Low-risk changes

For minimal, low-risk changes such as a small documentation correction, you
may commit directly to up-to-date `main`. Run the applicable checks, inspect
the diff, commit only the intended changes, and push to `origin/main`. Verify
the push and report the commit. This path skips the task branch, PR, and
Codex review.

## Pull request and Codex review

For all other changes, use one branch and one PR per task. Record the starting
branch, fetch `origin/main`, and create the task branch from it before editing.
When resuming, reuse the existing branch and PR and keep the original return
branch. A preview or review-only request is read-only. Preserve unrelated work.

1. **Open one PR.** Run the applicable project checks and inspect the diff.
   Commit only task files, push the branch, and open a ready-for-review PR
   into `main` with a summary and test results. Keep all fixes in this PR.
2. **Wait for the automatic Codex review.** Record the PR head SHA and the
   start of the round. Check the PR conversation, submitted reviews, inline
   threads, and reactions on the PR and the latest review request. Wait
   between checks and count only signals from the Codex GitHub app. A 👀
   means the review is in progress. Wait for a fresh 👍 or an explicit clean
   review even if the 👀 disappears.
3. **Verify every finding.** Check it against the current diff, behavior, and
   tests. Fix confirmed issues, add regression coverage where applicable,
   and record the evidence for any finding you rule out. Rerun affected
   checks, then commit and push fixes together. Resolve every finding before
   merging.
4. **Request another round.** After every round with findings, including one
   where you rule them all out, post one top-level PR comment containing
   exactly `@codex review`. Record the comment ID, time, and current head
   SHA, then return to step 2. If the automatic review never starts, send
   the same request once. Wait for pending reviews to finish before sending
   another request. Repeat until Codex reports a clean round.
5. **Confirm the reviewed commit.** Every push invalidates earlier review
   results, including a push to resolve conflicts. Match the reviewed SHA
   to the current head when available. Accept a fresh Codex 👍 only when it
   unambiguously belongs to the current round on an unchanged head. If
   unclear, request a fresh review after pending reviews finish. Immediately
   before merging, recheck the head, review threads, findings, required
   checks, and merge rules. Wait for pending checks and address failures.
6. **Merge and return.** Merge only after a clean review and successful
   required checks. Pin the merge to the reviewed head, for example with
   `gh pr merge "$pr" --merge --match-head-commit "$reviewed_sha"`. If the
   head changed, review it again. Verify that GitHub reports the PR merged,
   fetch `origin/main`, and return to the starting branch. If that branch
   is `main`, run `git merge --ff-only origin/main`. Report the PR URL,
   review outcome, checks, merge commit, and current branch.

If review or merge is blocked, including by a timeout or service error, leave
the PR open. Record the PR URL, branch, head SHA, latest review request,
outstanding findings, and return branch so the next session can resume the
same PR.
