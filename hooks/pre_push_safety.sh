#!/bin/bash
# pre_push_safety.sh
# PreToolUse hook for Claude Code: scans a git push for secrets and identity leaks.
# Exit 2 cancels the push, and Claude Code shows stderr to the model.
#
# Install: cp this file to ~/.claude/hooks/ && chmod +x ~/.claude/hooks/pre_push_safety.sh
# Wire up: see settings.example.json

# ── User config ───────────────────────────────────────────────────────────────
# Extra filename patterns to block, in grep -E syntax. Leave empty if not needed.
EXTRA_SENSITIVE_PATTERN=""
# Example: EXTRA_SENSITIVE_PATTERN="|my-keys\.md|internal-only"

# Names that must never appear as a commit author. Leave empty if not needed.
# Your computer's hostname is always checked.
IDENTITY_PATTERN=""
# Example: IDENTITY_PATTERN="My Real Name|myrealname"
# ─────────────────────────────────────────────────────────────────────────────

INPUT=$(cat)

COMMAND=$(printf '%s' "$INPUT" | python3 -c "
import json, sys
try:
    print((json.load(sys.stdin).get('tool_input') or {}).get('command') or '')
except ValueError:
    pass
" 2>/dev/null)

# git 'push' and git "push" run the same push, so take the quotes off that one word first.
UNQUOTED=$(printf '%s' "$COMMAND" | sed -E "s/(git[[:space:]]+([^;&|\"']*[[:space:]])?)'push'/\1push/g; s/(git[[:space:]]+([^;&|\"']*[[:space:]])?)\"push\"/\1push/g")
# Drop quoted text so echo "git push" doesn't trigger a scan. That also hides bash -c 'git push'.
UNQUOTED=$(printf '%s' "$UNQUOTED" | sed -E "s/'[^']*'//g; s/\"[^\"]*\"//g")
# git can follow a slash (/usr/bin/git push), a backslash (\git push) or a bracket, and push can end at ; & | or ).
printf '%s' "$UNQUOTED" | grep -qE '(^|[;&|(){/\\[:space:]])git[[:space:]]+([^;&|]*[[:space:]])?push([[:space:];&|)]|$)' || exit 0

# The hook runs where the session started, so follow `git -C dir` or `cd dir &&` to the real repo.
TARGET_DIR=$(printf '%s' "$COMMAND" | sed -nE 's/.*git[[:space:]]+-C[[:space:]]+("([^"]*)"|'\''([^'\'']*)'\''|([^[:space:]]+)).*/\2\3\4/p' | head -1)
if [[ -z "$TARGET_DIR" ]]; then
  TARGET_DIR=$(printf '%s' "$COMMAND" | sed -nE 's/^[[:space:]]*cd[[:space:]]+("([^"]*)"|'\''([^'\'']*)'\''|([^;&|[:space:]]+)).*/\2\3\4/p' | head -1)
fi
TARGET_DIR="${TARGET_DIR/#\~/$HOME}"
if [[ -n "$TARGET_DIR" && -d "$TARGET_DIR" ]]; then
  cd "$TARGET_DIR" || true
fi
if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "⚠️ [pre-push] Couldn't find the repo, so this push wasn't scanned. Use: cd \"<repo>\" && git push"
  exit 0
fi

# Scan the whole repo, even when the push runs from a subfolder.
cd "$(git rev-parse --show-toplevel)" 2>/dev/null || true

echo "[pre-push] Running security scan in ${PWD}"

BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null)
REMOTE_REF="origin/$BRANCH"
BLOCKED=0

if git rev-parse "$REMOTE_REF" >/dev/null 2>&1; then
  # core.quotepath=false keeps non-ASCII names as they are. Git would otherwise quote them as "\344\270..."
  # and a name such as .env at the end of that path would no longer match.
  CHANGED_FILES=$(git -c core.quotepath=false diff --name-only "$REMOTE_REF"..HEAD 2>/dev/null)
  DIFF_CONTENT=$(git diff "$REMOTE_REF"..HEAD 2>/dev/null)
  AUTHORS=$(git log --format='%h %an <%ae> committer:%cn <%ce>' "$REMOTE_REF"..HEAD 2>/dev/null)
else
  # A new branch: everything not on a remote yet is about to leave.
  CHANGED_FILES=$(git -c core.quotepath=false log --name-only --format= HEAD --not --remotes 2>/dev/null | sort -u)
  DIFF_CONTENT=$(git log -p --format= HEAD --not --remotes 2>/dev/null)
  AUTHORS=$(git log --format='%h %an <%ae> committer:%cn <%ce>' HEAD --not --remotes 2>/dev/null)
fi

# ── Identity ──────────────────────────────────────────────────────────────────
HOST=$(hostname -s 2>/dev/null)
ID_PATTERN="$IDENTITY_PATTERN"
if [[ -n "$HOST" && ! "$HOST" =~ [\\\[\]\(\)\{\}\.\*\+\?\^\$\|] ]]; then
  ID_PATTERN="${ID_PATTERN:+$ID_PATTERN|}$HOST"
fi
if [[ -n "$ID_PATTERN" ]]; then
  ID_HITS=$(printf '%s\n' "$AUTHORS" | grep -iE "$ID_PATTERN")
  if [[ -n "$ID_HITS" ]]; then
    echo "🚫 [pre-push] A commit author contains your real name or computer name:" >&2
    printf '%s\n' "$ID_HITS" | head -5 | sed 's/^/    /' >&2
    echo "    Fix: use your GitHub username and <username>@users.noreply.github.com in git config," >&2
    echo "    then rewrite the commits with git commit --amend --reset-author." >&2
    BLOCKED=1
  fi
fi

# ── Sensitive filenames ───────────────────────────────────────────────────────
BASE_PATTERN='(\.env$|\.env\.|\.clasprc|credentials\.json|service-account\.json|secret)'
FULL_PATTERN="${BASE_PATTERN}${EXTRA_SENSITIVE_PATTERN}"

# Case-insensitive, because macOS treats .ENV and CREDENTIALS.JSON as the same files as .env and credentials.json.
SENSITIVE_FILES=$(printf '%s\n' "$CHANGED_FILES" | grep -iE "$FULL_PATTERN" | grep -viE '\.env\.(example|sample|template)$')
if [[ -n "$SENSITIVE_FILES" ]]; then
  echo "🚫 [pre-push] Sensitive files detected:" >&2
  printf '%s\n' "$SENSITIVE_FILES" | sed 's/^/    /' >&2
  BLOCKED=1
fi

# ── Secret patterns in the diff ───────────────────────────────────────────────
# grep -E has no \w, so character classes are spelled out. [\w-] silently misses real keys.
SECRET_HITS=$(printf '%s\n' "$DIFF_CONTENT" | grep -E '^\+' | grep -vE '^\+\+\+' \
  | grep -vE '(EXAMPLE|PLACEHOLDER|YOUR_KEY_HERE|xxx|test123|changeme|<[^>]+>)' \
  | grep -E \
  '((A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}'\
'|AIza[A-Za-z0-9_-]{35}'\
'|sk-ant-(api03|admin01)-[a-zA-Z0-9_-]{93}AA'\
'|sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{58,74}T3BlbkFJ'\
'|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}'\
'|ghp_[0-9a-zA-Z]{36}'\
'|github_pat_[A-Za-z0-9_]{82}'\
'|gho_[0-9a-zA-Z]{36}'\
'|ghu_[0-9a-zA-Z]{36}'\
'|ghs_[0-9a-zA-Z]{36}'\
'|glpat-[A-Za-z0-9_-]{20}'\
'|(sk|rk)_(test|live|prod)_[a-zA-Z0-9]{10,99}'\
'|SG\.[a-zA-Z0-9=_.-]{22}\.[a-zA-Z0-9=_.-]{43}'\
'|SK[0-9a-fA-F]{32}'\
'|xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*'\
'|xox[pe]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9-]{28,34}'\
'|hf_[a-zA-Z]{34}'\
'|pplx-[a-zA-Z0-9]{48}'\
'|r8_[a-zA-Z0-9]{40}'\
'|npm_[a-z0-9]{36}'\
'|[0-9]{5,16}:A[a-zA-Z0-9_-]{34}'\
'|hvs\.[A-Za-z0-9_-]{90,120}'\
'|-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY'\
'|mongodb(\+srv)?://[^:]+:[^@]+@'\
'|postgres(ql)?://[^:]+:[^@]+@'\
'|mysql://[^:]+:[^@]+@'\
'|https?://[^/[:space:]:@]+:[^/[:space:]@]{8,}@'\
'|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy][[:space:]]*[=:][[:space:]]*["'"'"'][A-Za-z0-9+/=_-]{16,}["'"'"']'\
'|([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss][Ww][Dd])[[:space:]]*[=:][[:space:]]*["'"'"'][A-Za-z0-9+/=_-]{16,}["'"'"']'\
')')

if [[ -n "$SECRET_HITS" ]]; then
  echo "🚫 [pre-push] Possible API key or token detected:" >&2
  printf '%s\n' "$SECRET_HITS" | head -5 | sed 's/^/    /' >&2
  BLOCKED=1
fi

if [[ $BLOCKED -eq 1 ]]; then
  echo "" >&2
  echo "🚫 [pre-push] Push blocked. Review the items above before pushing manually." >&2
  exit 2
fi

echo "✅ [pre-push] Scan passed"
exit 0
