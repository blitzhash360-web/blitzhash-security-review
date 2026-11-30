# AGENTS.md — BlitzHash Security Review

Instructions for AI coding agents (Cursor, Claude Code, Codex, Copilot, Windsurf, Gemini, Qoder and others).

**Which case are you in?**

- **You were given this repo's link and asked to review / set it up in a project** → follow [Integrate Security Review into a project](#integrate-security-review-into-a-project), every step, in order.
- **You are working on this repo's own code** → skip to [Working on this repo](#working-on-this-repo).

---

## Integrate Security Review into a project

**Do not stop after running the demo or one scan.** The job is done when the project has the agent skill, a saved report whose findings you have confirmed and explained, a CI gate that passes today, and (with the user's OK) fixes for the critical items. Finish every step and the [Definition of done](#definition-of-done).

What it is: a read-only, offline, zero-dependency Node CLI that scans a project folder for 16 classes of problems (secrets in code, committed `.env`, secrets behind `NEXT_PUBLIC_`/`VITE_`, admin keys in browser code, unsigned webhooks, Supabase RLS gaps, injection, XSS, missing auth, input validation, rate limits, CORS, headers, open redirects, error leaks, risky dependencies) and writes a plain-English report. It never prints secret values. Node.js 18+, no install, no account.

### Step 0 — Ground rules (no regressions)

1. Run `git status`. Work on a clean tree or a new branch (`git checkout -b add-security-review`).
2. The scan itself changes nothing. The setup adds only: skill files (Step 3), `.github/workflows/security-review.yml` (Step 5) and one `.gitignore` line. Fixes (Step 6) are separate, small, one finding at a time, each approved by the user.
3. Never print, paste or commit a secret value. Refer to "the Stripe secret key in `lib/pay.ts` line 12", never the value.
4. Before and after any fix, run the host's own checks (Step 2). Everything that passed before must still pass.

### Step 1 — Detect the project

```bash
git status
cat package.json 2>/dev/null | head -40     # framework, scripts
ls package-lock.json pnpm-lock.yaml yarn.lock bun.lock* 2>/dev/null
ls .github/workflows 2>/dev/null
ls supabase/migrations firestore.rules 2>/dev/null
```

For a monorepo, scan the repo root (it walks every package) or pass the app folder instead of `.`. Use `--ignore <folder>` for vendored code or fixtures.

### Step 2 — Record the baseline

Run what exists in `package.json` and note pass/fail: `build`, `lint`, `typecheck` (or `npx tsc --noEmit` for TypeScript), `test`. Do not add new scripts.

### Step 3 — Add the agent skill

```bash
npx -y github:blitzhash360-web/blitzhash-security-review install-skill .                 # dry run: lists files
npx -y github:blitzhash360-web/blitzhash-security-review install-skill . --yes           # all targets
# or one/some: --target claude | cursor | agents (comma-separated)
```

Writes `.claude/skills/security-review/SKILL.md`, `.cursor/skills/security-review/SKILL.md`, `.agents/skills/security-review/SKILL.md`. **It overwrites those paths if they exist**: check the dry run first and skip targets that already hold a file you did not create.

### Step 4 — Scan and save the report

```bash
npx -y github:blitzhash360-web/blitzhash-security-review . --out SECURITY-REVIEW.md
grep -qxF 'SECURITY-REVIEW.md' .gitignore 2>/dev/null || echo 'SECURITY-REVIEW.md' >> .gitignore
```

Expected: a terminal summary with counts per severity (🔴 Critical, 🟠 High, 🟡 Medium, 🔵 Low) and `SECURITY-REVIEW.md` written; exit code 0. Add `--audit` for a full `npm audit` (network, needs `package-lock.json`).

Then **confirm each Critical and High finding** by opening the file and line it names. It is a pattern-based scanner: mark false positives as such (for intentional test fixtures, put `// security-review-ignore-file` in the first lines of that file, with the user's OK).

### Step 5 — CI gate (GitHub Actions)

Create `.github/workflows/security-review.yml` (if the project uses GitHub; for other CI, run the same `npx` command as a step):

```yaml
name: Security review
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  security-review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npx -y github:blitzhash360-web/blitzhash-security-review . --out SECURITY-REVIEW.md --fail-on high
      - if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-review
          path: SECURITY-REVIEW.md
```

**No regressions:** the gate must pass on the current code. Check locally:

```bash
npx -y github:blitzhash360-web/blitzhash-security-review . --fail-on high; echo "exit=$?"
```

If it exits 1, use `--fail-on critical` (or drop `--fail-on`) for now and tell the user to tighten it after the fixes. Use the branch name the project actually uses instead of `main`.

### Step 6 — Fix critical items (only with the user's OK)

Propose fixes one finding at a time: show the diff, wait for a yes, apply, re-run Step 2's checks and the scan. Typical fixes: move a secret to a server-only env var and tell the user to rotate it (rotation happens in the provider's dashboard, not in code); verify webhook signatures; add an auth check; enable RLS in a new migration. Never rewrite git history without a separate confirmation.

### Step 7 — Verify

```bash
npx -y github:blitzhash360-web/blitzhash-security-review . --out SECURITY-REVIEW.md    # counts should be equal or lower
git check-ignore SECURITY-REVIEW.md          # expect: SECURITY-REVIEW.md
git diff --stat                              # skill files, .gitignore, workflow, plus only the approved fixes
```

Re-run the Step 2 checks: all that passed before still pass.

### Step 8 — Report to the user

Plain English: counts, each Critical/High (where, why it matters, the fix), which ones you fixed, which are false positives, the CI threshold and how to tighten it. Say what the scan does not cover (live infrastructure, business logic, a human pentest).

### Definition of done

- [ ] Skill installed without overwriting files you did not create
- [ ] `SECURITY-REVIEW.md` written and git-ignored; every Critical/High confirmed or marked false positive
- [ ] CI workflow added with a `--fail-on` level that passes today
- [ ] Approved fixes applied, each followed by passing baseline checks and a re-scan
- [ ] User told the results, what was fixed, what remains, and what the scan does not cover

### Troubleshooting

| Symptom | Fix |
|---|---|
| Thousands of findings from `node_modules`, build output or fixtures | It skips common folders; add `--ignore <folder>` for others. |
| `SR02` says `.env` is committed but it is not | Run inside the git repo, or pass `--no-git` if git is unavailable. |
| `--audit` fails | Needs network and a `package-lock.json`; skip it for pnpm/yarn projects or run the package manager's own audit. |

### Rollback

Remove the skill files, `.github/workflows/security-review.yml`, the `.gitignore` line and the report. Revert any fix with `git revert <commit>` (or `git checkout -- <file>` if uncommitted).

---

## Working on this repo

- Zero dependencies, Node 18+, ESM. CLI `bin/security-review.mjs` → `src/cli.mjs`; rules in `src/rules.mjs`; scanner `src/scan.mjs`; report `src/report.mjs`; demo app `src/demo.mjs`.
- Test: `npm test` and `node bin/security-review.mjs demo`. A test enforces that no secret value ever appears in output; keep it passing. Add a test for every new rule.
- Never commit real keys; build fake ones at runtime. Keep claims honest (pattern-based review, not a pentest).
