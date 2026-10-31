# Claude Code Instructions

This repo is a security starter pack for Claude Code. When the user asks you to install or update it, follow the steps below. You don't need to ask for confirmation on each step.

## Trigger phrases

Any of: "install", "update", "set this up", "apply this", "幫我安裝", "幫我設定", "幫我更新" → run the full installation.

## Installation steps

**Step 1: Keep the user's folder list**

If the hooks already exist, note the entries in `FORBIDDEN_DIRS` and `FORBIDDEN_FILES` in `block_sensitive_read.sh`, and `EXTRA_SENSITIVE_PATTERN` and `IDENTITY_PATTERN` in `pre_push_safety.sh`, before you replace them.

**Step 2: Copy hooks**

```bash
mkdir -p ~/.claude/hooks
cp hooks/block_sensitive_read.sh hooks/bash_security_gate.sh hooks/block_sensitive_write.sh hooks/block_sensitive_prompt.sh hooks/pre_push_safety.sh ~/.claude/hooks/
chmod +x ~/.claude/hooks/block_sensitive_read.sh ~/.claude/hooks/bash_security_gate.sh ~/.claude/hooks/block_sensitive_write.sh ~/.claude/hooks/block_sensitive_prompt.sh ~/.claude/hooks/pre_push_safety.sh
```

**Step 3: Configure forbidden directories**

Put back any entries you noted in Step 1. On a first install, ask the user: "Where do you keep sensitive files like API keys? (e.g. `~/secrets/`)"

Then edit `~/.claude/hooks/block_sensitive_read.sh` and add their path to the `FORBIDDEN_DIRS` array near the top of the file. `bash_security_gate.sh` and `block_sensitive_write.sh` read the same list.

**Step 4: Merge hooks into settings.json**

Read `~/.claude/settings.json`. If it doesn't exist, treat it as `{}`.

Merge the `hooks` section from `settings.example.json` into it, preserving all existing keys and hooks. If an older install left entries for `block_sensitive_read.sh` or `pre_push_safety.sh`, replace them with the new ones, so no hook is registered twice. Write the result back to `~/.claude/settings.json`.

**Step 5: Add CLAUDE.md rules to a project (optional)**

Ask: "Which project do you want to add the security rules to? (leave blank to skip)"

If the user names a project:
- If that project already has a `CLAUDE.md`, append the contents of `CLAUDE.md.template` to it.
- If not, copy `CLAUDE.md.template` to that project as `CLAUDE.md`.
- Then tell the user to replace the `<PLACEHOLDER>` values in the file.

## Verification

After installation, run:

```bash
ls -la ~/.claude/hooks/
python3 tests/run_tests.py
```

Confirm the five hooks are present and executable and that the tests pass. If `python3` is missing, stop and tell the user, because the hooks let everything through without it. Then tell the user what was installed and remind them to restart Claude Code for hooks to take effect. They can resume with `claude --continue`.

## For developers

- Hooks run on macOS's bash 3.2, so avoid newer bash features.
- `grep -E` has no `\w`. Spell out character classes, because `[\w-]` silently misses real keys.
- Exit 2 shows stderr to the model, so block messages go to stderr.
- Don't name a hook with `secret`, `credential`, `token` or `key`. `block_sensitive_read.sh` would stop Claude from reading it.
- Add a case to `tests/run_tests.py` for every behavior change. Keep test keys fake and assembled at runtime.
