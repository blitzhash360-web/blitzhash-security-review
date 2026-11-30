<!-- agent-entry: read AGENTS.md -->
# Copilot instructions

Read and follow [AGENTS.md](../AGENTS.md) at the repo root.

- Integrating BlitzHash Security Review into a project: do every numbered step of the integration procedure, through the Definition of done. Do not stop after one scan: install the skill, save and confirm the report, add a CI gate that passes today, fix criticals with the user's OK.
- Working on this repo: `npm test && node bin/security-review.mjs demo`.
