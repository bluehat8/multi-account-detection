<!-- Paste this block into the project's agent instructions file:
     AGENTS.md (Codex, Copilot, Cursor, OpenCode, Windsurf, Zed, Jules, Amp...), CLAUDE.md, GEMINI.md,
     or .github/copilot-instructions.md.
     It assumes the kit is vendored at .agents/skills/multi-account-detection/ (copy or git submodule). -->

## Multi-account detection (one account per person)

When a task touches trials, free credits/quota, referral bonuses, intro prices, signup abuse,
duplicate or linked accounts, or "one account per person":

1. Read `.agents/skills/multi-account-detection/SKILL.md` and follow its workflow.
2. Reuse the reference code in that folder (`src/`, `sql/`, `integrations/`) instead of writing new detection logic;
   port it to the project's language if the backend isn't TypeScript.
3. Enforce only on free/subsidized benefits; never block login or paid usage automatically.
4. Legal and user-facing copy: start from `templates/` (ES/EN).
