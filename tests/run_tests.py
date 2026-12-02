#!/usr/bin/env python3
"""Runs every hook against made-up inputs. All keys here are fake. Nothing is pushed.

Usage: python3 tests/run_tests.py
"""
import json
import os
import shutil
import subprocess
import tempfile

HOOKS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hooks")
failures = 0

# Assembled at runtime so this file never looks like it holds a real key.
FAKE_GITHUB = "ghp_" + "a1B2" * 9
FAKE_GOOGLE = "AIza" + "b2C3d4E5" * 4 + "abc"
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_ANTHROPIC = "sk-ant-" + "abcdefgh12345678" * 2
FAKE_PEM_HEADER = "-" * 5 + "BEGIN RSA " + "PRIVATE" + " KEY" + "-" * 5
FAKE_GITHUB_PAT = "github" + "_pat_" + "aB3dE6gH9j" * 8 + "xy"
FAKE_GITLAB = "glpat" + "-" + "abcdefghij" * 2
FAKE_STRIPE = "sk_" + "live_" + "abcd1234" * 3
FAKE_STRIPE_RESTRICTED = "rk_" + "live_" + "abcd1234" * 3
FAKE_TELEGRAM = "123456789" + ":A" + "bCd3" * 8 + "ab"


def run(hook, payload, cwd=None, hooks_dir=HOOKS):
    done = subprocess.run(
        ["bash", os.path.join(hooks_dir, hook)],
        input=json.dumps(payload), capture_output=True, text=True, cwd=cwd,
    )
    return done.returncode, done.stdout, done.stderr


def check(name, condition):
    global failures
    print(("PASS " if condition else "FAIL ") + name)
    failures += 0 if condition else 1


def read_blocked(tool, **tool_input):
    return run("block_sensitive_read.sh", {"tool_name": tool, "tool_input": tool_input})[0] == 2


def write_blocked(path):
    return run("block_sensitive_write.sh", {"tool_name": "Write", "tool_input": {"file_path": path}})[0] == 2


def gate(command, hooks_dir=HOOKS):
    code, out, _ = run("bash_security_gate.sh", {"tool_input": {"command": command}}, hooks_dir=hooks_dir)
    return "deny" if code == 2 else "ask" if '"ask"' in out else "allow"


def prompt_blocked(text):
    return run("block_sensitive_prompt.sh", {"prompt": text})[0] == 2


# block_sensitive_read.sh
check("read blocks .env", read_blocked("Read", file_path="/p/.env"))
check("read blocks credentials.json", read_blocked("Read", file_path="/home/a/.moodle-student-kit/credentials.json"))
check("read blocks a keyword filename", read_blocked("Read", file_path="/p/api_token.txt"))
check("grep blocks a sensitive path", read_blocked("Grep", path="/p/.env", pattern="x"))
check("grep blocks a sensitive glob", read_blocked("Grep", path="/p", glob="credentials.json", pattern="x"))
check("glob blocks a sensitive pattern", read_blocked("Glob", pattern="**/.env"))
check("grep may search for the word token", not read_blocked("Grep", path="/p/src", pattern="token"))
check("read allows normal files", not read_blocked("Read", file_path="/p/main.py"))
check("read blocks uppercase names", read_blocked("Read", file_path="/p/CREDENTIALS.JSON"))
check("read allows example files", not read_blocked("Read", file_path="/p/.env.example"))
code, out, err = run("block_sensitive_read.sh", {"tool_name": "Read", "tool_input": {"file_path": "/p/.env"}})
check("read explains itself on stderr", "block-read" in err and out == "")
for name in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "id_ed25519_work", "ID_RSA"):
    check(f"read blocks the SSH private key {name}", read_blocked("Read", file_path=f"/home/a/.ssh/{name}"))
check("grep blocks an SSH private key path", read_blocked("Grep", path="/home/a/.ssh/id_rsa", pattern="x"))
for name in ("id_rsa.pub", "id_ed25519.pub", "known_hosts", "config"):
    check(f"read allows {name}", not read_blocked("Read", file_path=f"/home/a/.ssh/{name}"))
for name in ("id_rsa.bak", "id_ed25519.old", "id_ecdsa.pem"):
    check(f"read blocks the private key copy {name}", read_blocked("Read", file_path=f"/home/a/.ssh/{name}"))
check("read blocks the gh CLI hosts.yml", read_blocked("Read", file_path="/home/a/.config/gh/hosts.yml"))
check("read blocks the gh CLI hosts.yml via ~", read_blocked("Read", file_path="~/.config/gh/hosts.yml"))
check("read allows the gh CLI config.yml", not read_blocked("Read", file_path="/home/a/.config/gh/config.yml"))
check("read allows an unrelated hosts.yml", not read_blocked("Read", file_path="/p/ansible/hosts.yml"))

# block_sensitive_write.sh
check("write blocks .env", write_blocked("/p/.env"))
check("write blocks .env.local", write_blocked("/p/.env.local"))
check("write blocks credentials.json", write_blocked("/p/credentials.json"))
check("write allows .env.example", not write_blocked("/p/.env.example"))
check("write allows normal files", not write_blocked("/p/environment.md"))
check("write blocks uppercase names", write_blocked("/p/.ENV"))

# bash_security_gate.sh
check("gate denies cat .env", gate("cat .env") == "deny")
check("gate denies a piped read", gate("ls | head -1 credentials.json") == "deny")
check("gate denies python reading a key file", gate("python3 -c 'print(open(\"credentials.json\").read())'") == "deny")
check("gate denies a path with assignment", gate('F=1 cat ~/.kit/credentials.json') == "deny")
check("gate denies cp to stdout", gate("cp credentials.json /dev/stdout") == "deny")
check("gate denies find -exec", gate("find . -name credentials.json -exec cat {} ;") == "deny")
check("gate denies file -f", gate("file -f credentials.json") == "deny")
check("gate denies uppercase names", gate("cat CREDENTIALS.JSON") == "deny")
check("gate denies git show of a key file", gate("git show HEAD:credentials.json") == "deny")
check("gate denies cat of an SSH private key", gate("cat ~/.ssh/id_rsa") == "deny")
check("gate denies head of an ed25519 key", gate("head -1 ~/.ssh/id_ed25519") == "deny")
check("gate denies a key name with a suffix", gate("cat ~/.ssh/id_ed25519_work") == "deny")
check("gate denies an uppercase key name", gate("cat ~/.ssh/ID_RSA") == "deny")
check("gate denies a key read after cd", gate("cd ~/.ssh && cat id_ecdsa") == "deny")
check("gate denies cat of the gh CLI hosts.yml", gate("cat ~/.config/gh/hosts.yml") == "deny")
for name in ("id_rsa.bak", "id_ed25519.old", "id_ecdsa.pem", "id_rsa_work.bak", "id_dsa.backup", "ID_RSA.OLD"):
    check(f"gate denies a private key copy: {name}", gate(f"cat ~/.ssh/{name}") == "deny")
for name in ("id_rsa.pub", "ID_RSA.PUB", "id_ed25519_work.pub", "id_ecdsa.pub"):
    check(f"gate allows a public key: {name}", gate(f"cat ~/.ssh/{name}") == "allow")
check("gate allows cat of a public key", gate("cat ~/.ssh/id_rsa.pub") == "allow")
check("gate allows ls of a private key", gate("ls -la ~/.ssh/id_ed25519") == "allow")
check("gate allows ssh-add of a private key", gate("ssh-add ~/.ssh/id_ed25519") == "allow")
check("gate allows the ssh config file", gate("cat ~/.ssh/config") == "allow")
check("gate allows git add of an example file", gate("git add .env.example") == "allow")
check("gate allows ls", gate("ls -la ~/.kit/credentials.json") == "allow")
check("gate allows stat", gate("stat .env") == "allow")
check("gate allows normal commands", gate("python3 main.py") == "allow")
check("gate asks on rm -rf", gate("rm -rf build") == "ask")
check("gate asks on git reset --hard", gate("git reset --hard HEAD~1") == "ask")
check("gate asks on force push", gate("git push --force origin main") == "ask")
check("gate asks on -f", gate("git push -f origin main") == "ask")
check("gate asks on -fu", gate("git push -fu origin main") == "ask")
check("gate asks on a plus refspec", gate("git push origin +main") == "ask")
check("gate leaves a normal push alone", gate("git push origin main") == "allow")
check("gate asks on rm -r -f", gate("rm -r -f build") == "ask")
check("gate asks on long rm flags", gate("rm --recursive --force build") == "ask")
check("gate asks on /bin/rm -rf", gate("/bin/rm -rf build") == "ask")
check("gate leaves rm of one file alone", gate("rm note.txt") == "allow")
check("gate asks on a backslash-escaped rm", gate("\\rm -rf build") == "ask")
check("gate asks on a backslash rm after &&", gate("cd x && \\rm -rf build") == "ask")
check("gate leaves a backslash rm of one file alone", gate("\\rm note.txt") == "allow")
check("gate asks on git -C reset --hard", gate("git -C . reset --hard") == "ask")
# A deny later in the command must beat an earlier ask.
check("gate denies a read chained after rm -rf", gate("rm -rf x && cat .env") == "deny")
check("gate denies a read chained before rm -rf", gate("cat .env && rm -rf x") == "deny")
check("gate denies a read chained after force push", gate("git push --force && cat credentials.json") == "deny")
check("gate still asks on rm -rf next to safe commands", gate("ls && rm -rf x") == "ask")
code, out, _ = run("bash_security_gate.sh", {"tool_input": {"command": "rm -rf x && git reset --hard"}})
reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
check("gate joins several ask reasons into valid JSON", code == 0 and "rm -rf" in reason and "reset --hard" in reason)

# Commands that print every variable or a login token are denied. Naming one variable is fine.
for command in ["env", "printenv", "export", "export -p", "declare -p", "declare -x", "typeset -p", "set", "gh auth token",
                "env | sort", "/usr/bin/env", "sudo env", "FOO=1 env", "env -i", "env FOO=1", "cd x && env", "echo $(printenv)",
                "bash -c 'env'", "env 2>&1 | head", "ls; set", "gh auth status --show-token"]:
    check(f"gate denies an environment dump: {command}", gate(command) == "deny")
for command in ["env FOO=1 python3 main.py", "env -u FOO make", "printenv HOME", "printenv HOME PATH", "export FOO=1", "export FOO",
                "declare -p FOO", "declare -x FOO=1", "set -e", "set -o pipefail", "gh auth status", "gh auth login",
                "echo env", "git commit -m 'set up env'", "python3 -c 'd = defaultdict(set)'", "ls > env.txt"]:
    check(f"gate allows a single variable or a setting: {command}", gate(command) == "allow")
# printenv on a variable that holds a secret prints the secret, so those names are denied.
for command in ["printenv OPENAI_API_KEY", "printenv GITHUB_TOKEN", "printenv aws_secret_access_key", "printenv DB_PASSWORD",
                "printenv GH_PAT", "printenv HOME API_TOKEN", "env printenv MY_CREDENTIALS"]:
    check(f"gate denies printenv of a secret variable: {command}", gate(command) == "deny")
for command in ["printenv HOME", "printenv PATH", "printenv PYTHONPATH", "printenv SHELL USER", "printenv LANG", "printenv PATCH_LEVEL",
                "printenv PWD", "printenv OLDPWD", "declare -p HOME", "typeset -p PATH", "declare -x API_KEY=abc"]:
    check(f"gate allows printenv of a plain variable: {command}", gate(command) == "allow")
# Commands that print a stored login token, even with global flags in front.
for command in ["gh auth status --show-token", "gh auth status -t", "gh -R x auth token", "gh auth token --hostname h",
                "gh --hostname h auth token", "gh auth status --hostname h -t", "gh auth git-credential get", "git credential fill",
                "git -C x credential fill", "git credential-osxkeychain get", "git -c credential.helper= credential fill",
                "echo url | git credential fill"]:
    check(f"gate denies a stored-token printout: {command}", gate(command) == "deny")
for command in ["gh auth status", "gh auth login", "gh auth status --hostname h", "gh -R x repo view", "gh repo view auth",
                "git credential approve", "git credential reject", "git credential-osxkeychain store", "git status",
                "git config user.name x"]:
    check(f"gate allows gh and git without a token printout: {command}", gate(command) == "allow")
# Looking a program up is not running it.
for command in ["command -v env", "command -v printenv", "type env", "which env", "command -V env", "command -pv env", "type printenv",
                "which printenv"]:
    check(f"gate allows looking up a program: {command}", gate(command) == "allow")
for command in ["command env", "command -p env", "command printenv"]:
    check(f"gate still denies command running a dump: {command}", gate(command) == "deny")
# Wrapper commands that just run the next command.
for command in ["timeout 5 env", "timeout -k 1 5 printenv", "timeout 5s env", "watch -n 1 env", "watch 'env | sort'", "stdbuf -oL env",
                "stdbuf -o L printenv", "arch -arm64 env", "arch -x86_64 printenv", "caffeinate -i env", "caffeinate -t 5 printenv",
                "timeout 5 printenv OPENAI_API_KEY"]:
    check(f"gate sees through a wrapper: {command}", gate(command) == "deny")
for command in ["timeout 5 python3 main.py", "timeout 5 env FOO=1 make", "watch -n 1 ls", "stdbuf -oL python3 main.py",
                "arch -arm64 python3 main.py", "caffeinate -i make", "caffeinate -t 5 printenv HOME", "timeout 5 printenv PATH"]:
    check(f"gate allows a wrapped harmless command: {command}", gate(command) == "allow")
# More secret-looking names, and declare -p or typeset -p on them.
for command in ["printenv MY_PASS", "printenv PGPASSWORD", "printenv DB_PWD", "printenv AUTH_HEADER", "printenv DATABASE_URL",
                "declare -p API_KEY", "typeset -p GH_TOKEN", "declare -p DB_PASSWORD", "declare -px SECRET_VALUE", "typeset -p DATABASE_URL"]:
    check(f"gate denies a secret-named variable: {command}", gate(command) == "deny")
# macOS ignores case in command names, so ENV and PrintEnv really run env and printenv.
for command in ["ENV", "PrintEnv", "PRINTENV", "Env FOO=1", "/usr/bin/ENV", "sudo ENV", "FOO=1 PrintEnv", "env PRINTENV", "PrintEnv OPENAI_API_KEY"]:
    check(f"gate denies a mixed-case environment dump: {command}", gate(command) == "deny")
for command in ["ENV FOO=1 python3 main.py", "PrintEnv HOME", "Env -u FOO make"]:
    check(f"gate allows a mixed-case single variable: {command}", gate(command) == "allow")
check("gate denies a Dockerfile ENV line in a heredoc (accepted trade-off)", gate("cat > Dockerfile <<'EOF'\nENV X=1\nEOF") == "deny")

with tempfile.TemporaryDirectory() as tmp:
    for name in ("bash_security_gate.sh", "block_sensitive_read.sh", "block_sensitive_write.sh"):
        shutil.copy(os.path.join(HOOKS, name), tmp)
    path = os.path.join(tmp, "block_sensitive_read.sh")
    text = open(path, encoding="utf-8").read().replace('  # "secrets"\n', '  "secrets"\n')
    open(path, "w", encoding="utf-8").write(text)
    check("gate reuses FORBIDDEN_DIRS", gate("cat ~/secrets/notes.txt", tmp) == "deny")
    code = run("block_sensitive_write.sh", {"tool_input": {"file_path": "/h/secrets/a.txt"}}, hooks_dir=tmp)[0]
    check("write reuses FORBIDDEN_DIRS", code == 2)

# FORBIDDEN_DIRS ignores case and follows symlinks.
with tempfile.TemporaryDirectory() as tmp:
    for name in ("block_sensitive_read.sh", "block_sensitive_write.sh"):
        shutil.copy(os.path.join(HOOKS, name), tmp)
    path = os.path.join(tmp, "block_sensitive_read.sh")
    text = open(path, encoding="utf-8").read().replace('  # "secrets"\n', '  "secrets"\n')
    open(path, "w", encoding="utf-8").write(text)
    vault, other = os.path.join(tmp, "secrets"), os.path.join(tmp, "other")
    os.makedirs(vault)
    os.makedirs(other)
    for folder in (vault, other):
        open(os.path.join(folder, "note.txt"), "w").write("x\n")
    os.symlink(vault, os.path.join(tmp, "shortcut"))
    os.symlink(os.path.join(vault, "note.txt"), os.path.join(tmp, "linked_note.txt"))

    def dir_blocked(tool="Read", cwd=None, **tool_input):
        payload = {"tool_name": tool, "tool_input": tool_input}
        if cwd:
            payload["cwd"] = cwd
        return run("block_sensitive_read.sh", payload, hooks_dir=tmp)[0] == 2

    check("read blocks a file in a forbidden folder", dir_blocked(file_path=os.path.join(vault, "note.txt")))
    check("read blocks a symlinked folder", dir_blocked(file_path=os.path.join(tmp, "shortcut", "note.txt")))
    check("read blocks a symlinked file", dir_blocked(file_path=os.path.join(tmp, "linked_note.txt")))
    check("grep blocks a symlinked folder", dir_blocked("Grep", path=os.path.join(tmp, "shortcut"), pattern="x"))
    check("read blocks a relative symlink path", dir_blocked(cwd=tmp, file_path="shortcut/note.txt"))
    check("read blocks a forbidden folder in other case", dir_blocked(file_path="/h/SECRETS/a.txt"))
    check("read blocks mixed case", dir_blocked(file_path="/h/Secrets/a.txt"))
    check("read allows a file outside the forbidden folders", not dir_blocked(file_path=os.path.join(other, "note.txt")))
    check("read allows a normal file with the folder in its content", not dir_blocked("Grep", path=other, pattern="secrets"))

    def write_dir_blocked(cwd=None, **tool_input):
        payload = {"tool_name": "Write", "tool_input": tool_input}
        if cwd:
            payload["cwd"] = cwd
        return run("block_sensitive_write.sh", payload, hooks_dir=tmp)[0] == 2

    check("write blocks a new file in a forbidden folder", write_dir_blocked(file_path=os.path.join(vault, "new.txt")))
    check("write blocks a new file through a symlinked folder", write_dir_blocked(file_path=os.path.join(tmp, "shortcut", "new.txt")))
    check("write blocks an existing file through a symlinked file", write_dir_blocked(file_path=os.path.join(tmp, "linked_note.txt")))
    check("write blocks a relative symlink path", write_dir_blocked(cwd=tmp, file_path="shortcut/new.txt"))
    check("write blocks a forbidden folder in other case", write_dir_blocked(file_path="/h/SECRETS/a.txt"))
    check("write blocks mixed case", write_dir_blocked(file_path="/h/Secrets/a.txt"))
    check("write allows a file outside the forbidden folders", not write_dir_blocked(file_path=os.path.join(other, "new.txt")))
    check("write allows a relative path outside the forbidden folders", not write_dir_blocked(cwd=other, file_path="new.txt"))

# A symlink that leads to a credential file is blocked too. Other symlinks are fine.
with tempfile.TemporaryDirectory() as tmp:
    os.makedirs(os.path.join(tmp, "docs"))
    os.makedirs(os.path.join(tmp, "other"))
    for name in (".env", "credentials.json", "plain.txt", "docs/.env.example"):
        open(os.path.join(tmp, name), "w").write("x\n")
    for link, target in [("notes.txt", ".env"),                      # innocent name, credential target
                         ("settings_copy.json", "credentials.json"),
                         ("dangling.txt", "future/.ENV"),            # the target doesn't exist yet
                         ("other/.env.example", ".env"),             # an example name that leads to the real file
                         ("link_to_plain.txt", "plain.txt"),
                         ("link_to_example.txt", "docs/.env.example")]:
        os.symlink(os.path.join(tmp, target), os.path.join(tmp, link))

    def link_write_blocked(name, cwd=None):
        path = name if cwd else os.path.join(tmp, name)
        payload = {"tool_name": "Write", "tool_input": {"file_path": path}}
        if cwd:
            payload["cwd"] = cwd
        return run("block_sensitive_write.sh", payload)[0] == 2

    check("write blocks a symlink that leads to .env", link_write_blocked("notes.txt"))
    check("write blocks a symlink that leads to credentials.json", link_write_blocked("settings_copy.json"))
    check("write blocks a symlink to a credential file that doesn't exist yet", link_write_blocked("dangling.txt"))
    check("write blocks an example-named symlink that leads to .env", link_write_blocked("other/.env.example"))
    check("write blocks a relative symlink that leads to .env", link_write_blocked("notes.txt", cwd=tmp))
    check("write allows a symlink to a normal file", not link_write_blocked("link_to_plain.txt"))
    check("write allows a symlink to an example file", not link_write_blocked("link_to_example.txt"))
    check("write allows a real example file", not link_write_blocked("docs/.env.example"))

# block_sensitive_prompt.sh
for label, value in [("GitHub", FAKE_GITHUB), ("Google", FAKE_GOOGLE), ("AWS", FAKE_AWS), ("Anthropic", FAKE_ANTHROPIC)]:
    check(f"prompt blocks a {label} key", prompt_blocked(f"here is my log {value}"))
for label, value in [("GitHub fine-grained", FAKE_GITHUB_PAT), ("GitLab", FAKE_GITLAB), ("Stripe", FAKE_STRIPE),
                     ("Stripe restricted", FAKE_STRIPE_RESTRICTED), ("Telegram bot", FAKE_TELEGRAM)]:
    check(f"prompt blocks a {label} token", prompt_blocked(f"curl -H 'x: {value}' https://example.com"))
check("prompt allows talking about the new prefixes", not prompt_blocked("GitLab tokens start with glpat-, Stripe with sk_live_, GitHub with github_pat_."))
check("prompt allows a short colon number", not prompt_blocked("Meeting 12345:AB is at 3pm, ratio 16:9"))
check("prompt blocks a private key", prompt_blocked(FAKE_PEM_HEADER))
check("prompt allows talking about prefixes", not prompt_blocked("Why do OpenAI keys start with sk- and AWS with AKIA?"))
check("prompt allows normal text", not prompt_blocked("Fix the bug in src/main.py"))


# pre_push_safety.sh
def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


def push_blocked(content, filename="note.txt", extra_config=None, template='cd "{}" && git push origin main', subdir=None,
                 new_branch=False, then_remove=False):
    """The change is committed at the repo root. With subdir, the command runs from that subfolder.
    With new_branch, the change goes on a branch the remote doesn't have yet, so the other scan path runs.
    With then_remove, the next commit deletes the file again, so only the history still holds it."""
    with tempfile.TemporaryDirectory() as tmp:
        origin, work = os.path.join(tmp, "origin.git"), os.path.join(tmp, "work")
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", origin], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", work], check=True)
        git(work, "config", "user.name", "tester")
        git(work, "config", "user.email", "tester@users.noreply.github.com")
        git(work, "remote", "add", "origin", origin)
        open(os.path.join(work, "base.txt"), "w").write("base\n")
        if subdir:
            os.makedirs(os.path.join(work, subdir))
            open(os.path.join(work, subdir, "inner.txt"), "w").write("inner\n")
        git(work, "add", ".")
        git(work, "commit", "-qm", "base")
        git(work, "push", "-q", "origin", "main")
        if extra_config:
            git(work, "config", *extra_config)
        if new_branch:
            git(work, "checkout", "-q", "-b", "feature")
            template = template.replace("origin main", "origin feature")
        os.makedirs(os.path.dirname(os.path.join(work, filename)), exist_ok=True)
        open(os.path.join(work, filename), "w").write(content)
        git(work, "add", ".")
        git(work, "commit", "-qm", "change")
        if then_remove:
            git(work, "rm", "-q", "-f", filename)
            git(work, "commit", "-qm", "remove")
        payload = {"tool_input": {"command": template.format(os.path.join(work, subdir) if subdir else work)}}
        return run("pre_push_safety.sh", payload)[0] == 2


check("push blocks a GitHub token", push_blocked(f"value {FAKE_GITHUB}\n"))
check("push blocks a Google key", push_blocked(f"value {FAKE_GOOGLE}\n"))
check("push blocks an AWS key", push_blocked(f"value {FAKE_AWS}\n"))
check("push blocks a .env file", push_blocked("A=1\n", ".env"))
check("push blocks a hostname in the author", push_blocked("hi\n", extra_config=("user.email", "me@" + subprocess.run(["hostname", "-s"], capture_output=True, text=True).stdout.strip())))
check("push allows normal content", not push_blocked("hello\n"))
for label, template in [
    ("an env prefix", 'cd "{}" && GIT_TERMINAL_PROMPT=0 git push origin main'),
    ("env", 'cd "{}" && env X=1 git push origin main'),
    ("sudo", 'cd "{}" && sudo git push origin main'),
    ("git -C", 'git -C "{}" push origin main'),
]:
    check(f"push scans a command with {label}", push_blocked(f"value {FAKE_GITHUB}\n", template=template))
for label, template in [
    ("push then a semicolon", 'git -C "{}" push; echo done'),
    ("push then &&", 'git -C "{}" push&& echo done'),
    ("push then a pipe", 'git -C "{}" push|cat'),
    ("push then a background &", 'git -C "{}" push&'),
    ("a bracketed push", '(git -C "{}" push)'),
    ("a quoted subcommand", 'cd "{}" && git \'push\' origin main'),
    ("a double-quoted subcommand", 'cd "{}" && git "push" origin main'),
    ("a backslash before git", 'cd "{}" && \\git push origin main'),
]:
    check(f"push scans a command with {label}", push_blocked(f"value {FAKE_GITHUB}\n", template=template))
check("push ignores single-quoted git push text", run("pre_push_safety.sh", {"tool_input": {"command": "echo 'git push'"}})[1] == "")
check("push allows .env.example", not push_blocked("A=YOUR_KEY_HERE\n", ".env.example"))
check("push scans the whole repo from a subfolder", push_blocked(f"value {FAKE_GITHUB}\n", subdir="sub"))
check("push from a subfolder allows normal content", not push_blocked("hello\n", subdir="sub"))
check("push from a subfolder still blocks a sensitive filename", push_blocked("A=1\n", ".env", subdir="sub"))
check("push blocks a .env in a non-ASCII folder", push_blocked("A=1\n", "資料/.env"))
check("push blocks a .env in a non-ASCII folder on a new branch", push_blocked("A=1\n", "資料/.env", new_branch=True))
check("push blocks a .env on a new branch", push_blocked("A=1\n", ".env", new_branch=True))
check("push allows normal content in a non-ASCII folder", not push_blocked("hello\n", "資料/note.txt"))
check("push allows normal content on a new branch", not push_blocked("hello\n", new_branch=True))
check("push blocks a secret that a later commit deletes", push_blocked(f"value {FAKE_GITHUB}\n", then_remove=True))
check("push blocks a deleted secret on a new branch", push_blocked(f"value {FAKE_GITHUB}\n", then_remove=True, new_branch=True))
check("push blocks a .env that a later commit deletes", push_blocked("A=1\n", ".env", then_remove=True))
check("push allows normal content that a later commit deletes", not push_blocked("hello\n", then_remove=True))
check("push blocks an uppercase .ENV", push_blocked("A=1\n", ".ENV"))
check("push blocks CREDENTIALS.JSON", push_blocked("{}\n", "CREDENTIALS.JSON"))
check("push allows an uppercase .ENV.EXAMPLE", not push_blocked("A=YOUR_KEY_HERE\n", ".ENV.EXAMPLE"))
check("push scans a full-path /usr/bin/git push", push_blocked(f"value {FAKE_GITHUB}\n", template='cd "{}" && /usr/bin/git push origin main'))
check("push ignores a word that only contains git",run("pre_push_safety.sh", {"tool_input": {"command": "ls ./digit push"}})[1] == "")
check("push ignores the words in other commands", run("pre_push_safety.sh", {"tool_input": {"command": 'echo "git push"'}})[1] == "")

print(f"\n{'All tests passed' if not failures else str(failures) + ' test(s) failed'}")
raise SystemExit(1 if failures else 0)
