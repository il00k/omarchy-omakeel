# AGENTS.md — OmaKeel

This repository IS an **Omarchy shell plugin project** (`il00k/omarchy-omakeel`, plugin ID `io.github.il00k.omakeel`).

## Omarchy Skills & Conventions
- Globally linked `omarchy-*` agent skills (especially `omarchy-make-plugin`) **apply to this repo**.
- Follow `AGENTS.md` and the `omarchy-make-plugin` guide; where Omarchy conventions conflict with pstack skills, Omarchy conventions win (keep required reason comments, Omarchy palette & QML style, one logical change per commit).
- **Never** run `omarchy-agent-skills-link` or `omarchy dev link`.
- Do **not** modify system files under `/etc` or run `sudo` automatically; keep the plugin and scanner strictly read-only by default, shipping any `pacman` hook or systemd timer as opt-in helpers.

## Workflow & Docs
- Keep GitHub (PRs, issues) and the repository's `.md` documentation (`README.md`, `docs/`) updated in the same change as the code.
- Validate the plugin with `omarchy plugin validate <plugin-folder>` before opening or updating a PR.
- Keep PR descriptions short, clear, and polite.
