#!/bin/bash
# bash_security_gate.sh
# PreToolUse hook for Claude Code: covers what block_sensitive_read.sh can't see in the Bash tool.
#   1. Reading a sensitive file through the shell (cat, head, grep, python...) is denied.
#   2. Printing every environment variable or a stored login token is denied: env, printenv, export -p,
#      declare -p, set, gh auth token, git credential fill, and printenv or declare -p on a secret-looking
#      name such as OPENAI_API_KEY. Command names match in any case (ENV, PrintEnv), and wrappers such as
#      sudo, env, timeout and watch are followed.
#   3. rm -rf, git reset --hard and force push ask you first.
#
# This is pattern matching, not a sandbox. A script built to get around it still can.
# Known gaps: recursive search from a parent folder, wildcards such as cat cred*.json, split
# names such as cred''entials.json, and paths assembled from variables.
# Known gaps in the environment rule: xargs, alias, echo env | sh, bash <<< env, ps eww, python3 -c
# reading os.environ, echo $TOKEN, and a custom GH_CONFIG_DIR. A Dockerfile line such as ENV X=1
# inside a heredoc reads as the env command and is denied. That is the safe direction.
#
# Install: cp this file to ~/.claude/hooks/ && chmod +x ~/.claude/hooks/bash_security_gate.sh
# Wire up: see settings.example.json

INPUT=$(cat)
COMMAND=$(printf '%s' "$INPUT" | python3 -c "
import json, sys
try:
    print((json.load(sys.stdin).get('tool_input') or {}).get('command') or '')
except ValueError:
    pass
" 2>/dev/null)
[ -z "$COMMAND" ] && exit 0

# ask only records a reason. Every check still runs, and a deny anywhere beats an ask.
# Without that, "cat .env && rm -rf x" would stop at the rm prompt, and approving it would read .env.
ASK_REASON=""
ask() {
  ASK_REASON="${ASK_REASON:+$ASK_REASON }$1"
}

deny() {
  echo "🚫 [bash-gate] This command touches a sensitive file with a program that can read it." >&2
  echo "🚫 [bash-gate] Contents will NOT be sent to Anthropic servers. To check a file exists, use ls or stat." >&2
  exit 2
}

# ── Destructive commands ──────────────────────────────────────────────────────
if printf '%s' "$COMMAND" | grep -qE '(^|[;&|([:space:]\\])([^[:space:]]*/)?rm[[:space:]]' \
  && printf '%s' "$COMMAND" | grep -qE '[[:space:]](-[A-Za-z]*[rR][A-Za-z]*|--recursive)([[:space:]]|$)' \
  && printf '%s' "$COMMAND" | grep -qE '[[:space:]](-[A-Za-z]*f[A-Za-z]*|--force)([[:space:]]|$)'; then
  ask "This runs rm -rf. Check that the target is correct."
fi
if printf '%s' "$COMMAND" | grep -qE 'git[[:space:]]+([^;|&]*[[:space:]])?reset[[:space:]]+[^;|&]*--hard'; then
  ask "This runs git reset --hard, which discards uncommitted work for good."
fi
if printf '%s' "$COMMAND" | grep -qE 'git[[:space:]]+([^;|&]*[[:space:]])?push([[:space:]]+[^;|&]*)?[[:space:]](--force(-with-lease)?|-[A-Za-z]*f[A-Za-z]*|\+[^[:space:]]+)([[:space:]]|$)'; then
  ask "This is a force push, which rewrites history on the remote."
fi

# ── Environment dumps ─────────────────────────────────────────────────────────
# env, printenv, export -p, declare -p, set and gh auth token print every variable or a login token
# into the conversation. Naming one variable (printenv HOME, env FOO=1 cmd, export FOO=1) is fine,
# except printenv and declare -p on a name that looks like a secret (key, token, secret, pass, pwd,
# credential, auth, database_url, pat).
# The check reads shell words, so a quoted "env" or python's defaultdict(set) doesn't trigger it.
# Known gaps: alias, xargs env, and any command that builds the word at run time.
ENV_DUMP_CHECK='
import os, re, shlex, sys

SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
PUNCT = set(";|&()<>\n")
# Words that only start the real command. Each value is (options that take an argument, plain
# arguments to skip before the command, such as the duration after timeout).
NONE = (set(), 0)
WRAPPERS = {"sudo": ({"-u", "-g"}, 0), "nice": ({"-n"}, 0), "timeout": ({"-s", "-k"}, 1), "watch": ({"-n"}, 0),
            "stdbuf": ({"-i", "-o", "-e"}, 0), "arch": ({"-e", "-d"}, 0), "caffeinate": ({"-t", "-w"}, 0),
            "command": NONE, "builtin": NONE, "exec": NONE, "nohup": NONE, "time": NONE, "!": NONE, "{": NONE,
            "if": NONE, "then": NONE, "else": NONE, "elif": NONE, "do": NONE, "while": NONE, "until": NONE}
ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
# Variable names that hold secrets. "pat" and "pwd" count only as words (GH_PAT, DB_PWD), so PATH,
# PWD and OLDPWD stay allowed.
SECRET_NAME = re.compile(r"key|token|secret|pass|credential|auth|database_url|[_-]pwd|pwd[_-]|(^|[_-])pat($|[_-])", re.I)


def tokens(text):
    lex = shlex.shlex(text.replace("`", ";"), posix=True, punctuation_chars=";|&()<>\n")
    lex.whitespace, lex.commenters, lex.whitespace_split = " \t\r", "", True
    return list(lex)


def words(args, value_options):
    """The plain words of a command, with options and their values left out."""
    out, i = [], 0
    while i < len(args):
        if args[i].startswith("-"):
            i += 2 if args[i] in value_options else 1
        else:
            out.append(args[i])
            i += 1
    return out


def check(seg):
    seg = list(seg)
    while True:
        while seg and ASSIGN.match(seg[0]):
            seg.pop(0)
        if not seg:
            return []
        verb, args = os.path.basename(seg[0]).lower(), seg[1:]  # macOS runs ENV and PrintEnv as env and printenv
        if verb == "command" and any(re.fullmatch(r"-[a-zA-Z]*[vV][a-zA-Z]*", a) for a in args[:1]):
            return []  # command -v env only looks the program up
        if verb in WRAPPERS:
            value_options, skip = WRAPPERS[verb]
            seg = args
            while seg and seg[0].startswith("-"):
                seg = seg[2:] if seg[0] in value_options else seg[1:]
            seg = seg[skip:]
            if verb == "watch":  # watch runs its arguments as one shell command
                return hits(" ".join(seg))
        elif verb == "env":
            i = 0
            while i < len(args) and (args[i].startswith("-") or ASSIGN.match(args[i])):
                i += 2 if args[i] in ("-u", "-C", "-S") else 1
            if i >= len(args):
                return ["env"]
            seg = args[i:]
        else:
            break
    pos = [a for a in args if not a.startswith("-")]
    flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    if verb == "printenv" and not pos:
        return ["printenv"]
    if verb == "printenv" and any(SECRET_NAME.search(name) for name in pos):
        return ["printenv of a secret variable"]
    if verb == "export" and (not pos or "p" in flags):
        return ["export"]
    if verb in ("declare", "typeset") and not pos and (not args or "p" in flags or "x" in flags):
        return [verb]
    if verb in ("declare", "typeset") and "p" in flags and any(SECRET_NAME.search(name.split("=")[0]) for name in pos):
        return [verb + " of a secret variable"]
    if verb == "set" and not args:
        return ["set"]
    if verb == "gh":
        sub = words(args, {"-R", "--repo", "--hostname", "-h"})[:2]
        shows_token = any(a == "-t" or a.startswith("--show-token") for a in args)
        if sub in (["auth", "token"], ["auth", "git-credential"]) or (sub == ["auth", "status"] and shows_token):
            return ["gh auth token"]
    if verb == "git":
        sub = words(args, {"-C", "-c", "--git-dir", "--work-tree", "--namespace"})[:2]
        if sub == ["credential", "fill"] or (sub[:1] and sub[0].startswith("credential-") and sub[1:] == ["get"]):
            return ["git credential"]
    if verb in SHELLS:
        for i, arg in enumerate(args[:-1]):
            if re.fullmatch(r"-[a-z]*c", arg):
                return hits(args[i + 1])
    if verb == "eval":
        return hits(" ".join(args))
    return []


def hits(text):
    try:
        words = tokens(text)
    except ValueError:  # unbalanced quotes: fall back to splitting on separators
        words = [w for part in re.split(r"[;&|()`\n<>]", text) for w in part.split() + [";"]]
    found, seg, skip = [], [], False
    for word in words + [";"]:
        if skip:  # the file name after a redirect
            skip = False
        elif word and set(word) <= PUNCT:
            if set(word) & set("<>") and set(word) <= set("<>&"):
                if seg and seg[-1].isdigit():  # the 2 in 2>&1
                    seg.pop()
                skip = True
            found += check(seg)
            seg = []
        else:
            seg.append(word)
    return found


print(" ".join(hits(sys.stdin.read())))
'
ENV_HIT=$(printf '%s' "$COMMAND" | python3 -c "$ENV_DUMP_CHECK" 2>/dev/null)
if [ -n "$ENV_HIT" ]; then
  echo "🚫 [bash-gate] This command prints every environment variable or a login token ($ENV_HIT), so secrets would reach the model." >&2
  echo "🚫 [bash-gate] Name the variable you need, for example printenv HOME. To set one for a command, use FOO=1 command." >&2
  exit 2
fi

# ── Sensitive files ───────────────────────────────────────────────────────────
# SSH private keys have no keyword in the name. id_rsa, id_ed25519, id_ecdsa and id_dsa count with any
# suffix (.bak, .old, .pem), the same as in block_sensitive_read.sh. Only a name ending in .pub is a
# public key, so those names are cut out of the command before matching.
# ssh -i <key> is denied too, because ssh can't be told apart from a reader. ssh-add and ssh-keygen pass.
KEY_NAME='[iI][dD]_([rR][sS][aA]|[eE][dD]25519|[eE][cC][dD][sS][aA]|[dD][sS][aA])'
PATTERN='\.env([^a-zA-Z0-9_-]|$)|\.clasprc|credentials\.json|service-account\.json'
PATTERN="$PATTERN|id_(rsa|ed25519|ecdsa|dsa)|\.config/gh/hosts\.yml"

# Reuse the folder list from block_sensitive_read.sh, so there's one place to edit.
FORBIDDEN_DIRS=()
READ_HOOK="$(dirname "$0")/block_sensitive_read.sh"
if [ -f "$READ_HOOK" ]; then
  eval "$(sed -n '/^FORBIDDEN_DIRS=(/,/^)/p' "$READ_HOOK")"
fi
for dir in "${FORBIDDEN_DIRS[@]}"; do
  PATTERN="$PATTERN|$dir"
done

# Example files hold no real values. macOS treats CREDENTIALS.JSON and credentials.json as one file.
if printf '%s' "$COMMAND" | sed -E "s/\.env\.(example|sample|template)//g; s/${KEY_NAME}[a-zA-Z0-9_-]*\.[pP][uU][bB]//g" | grep -qiE "$PATTERN"; then
  # Split on shell separators and check every verb. These verbs can't print a file's contents.
  # cp, find and file stay off the list: cp x /dev/stdout, find -exec and file -f all can.
  while IFS= read -r segment; do
    segment="${segment#"${segment%%[![:space:]]*}"}"
    segment=$(printf '%s' "$segment" | sed -E 's/^([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]*)+//')
    [ -z "$segment" ] && continue
    verb=$(printf '%s' "$segment" | sed -E 's/^([[:alnum:]_.\/-]+).*/\1/')
    case "${verb##*/}" in
      ls|stat|du|test|\[|mv|rm|chmod|chown|touch|mkdir|rmdir|ln|echo|printf|basename|dirname|wc|ssh-add|ssh-keygen) ;;
      git)
        case "$(printf '%s' "$segment" | awk '{print $2}')" in
          add|commit|status|rm|mv|check-ignore|ls-files) ;;
          *) deny ;;
        esac
        ;;
      *) deny ;;
    esac
  done <<< "$(printf '%s' "$COMMAND" | tr ';|&()`' '\n')"
fi

if [ -n "$ASK_REASON" ]; then
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"%s"}}\n' "$ASK_REASON"
fi
exit 0
