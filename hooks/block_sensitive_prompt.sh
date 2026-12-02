#!/bin/bash
# block_sensitive_prompt.sh
# UserPromptSubmit hook for Claude Code: stops a prompt that contains a real API key.
# The other hooks guard files. This one guards what you paste, such as a log or a curl command.
#
# Each pattern needs a prefix, a length and a character set, so talking about "sk-" keys passes.
#
# Install: cp this file to ~/.claude/hooks/ && chmod +x ~/.claude/hooks/block_sensitive_prompt.sh
# Wire up: see settings.example.json

python3 -c '
import json, re, sys

PATTERNS = {
    "Anthropic or OpenAI key": r"sk-(ant-|proj-)?[A-Za-z0-9_-]{20,}",
    "GitHub token": r"gh[posru]_[A-Za-z0-9]{36,}",
    "GitHub fine-grained token": r"github_pat_[A-Za-z0-9_]{82}",
    "GitLab token": r"glpat-[A-Za-z0-9_-]{20}",
    "Stripe live key": r"(sk|rk)_live_[A-Za-z0-9]{10,99}",
    "Telegram bot token": r"[0-9]{5,16}:A[A-Za-z0-9_-]{34}",
    "AWS key": r"AKIA[0-9A-Z]{16}",
    "Slack token": r"xox[baprs]-[A-Za-z0-9-]{10,}",
    "Google API key": r"AIza[0-9A-Za-z_-]{35}",
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
}

try:
    prompt = json.load(sys.stdin).get("prompt") or ""
except ValueError:
    sys.exit(0)

for name, pattern in PATTERNS.items():
    if re.search(pattern, prompt):
        print(f"🚫 [block-prompt] Your message looks like it contains a {name}, so it was not sent.", file=sys.stderr)
        print("🚫 [block-prompt] Remove the key and send it again. If it was real, consider replacing it.", file=sys.stderr)
        sys.exit(2)
'
