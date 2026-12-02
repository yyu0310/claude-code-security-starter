# claude-code-security-starter

[English](README.md) | [繁體中文](README.zh-TW.md) | 简体中文

Claude Code 新手安全配置包。CLAUDE.md 规则加上预构建 hooks，在凭据泄露前就拦截。

## 先看这个视频（建议）

[![Claude Code Hooks 教程](https://img.youtube.com/vi/2pM-7fBXc_M/maxresdefault.jpg)](https://www.youtube.com/watch?v=2pM-7fBXc_M)

## 为什么需要这个

Claude Code 每次读取文件，内容都会发送到 Anthropic 服务器。默认没有任何防护，只要你或 Claude 不小心请求，它就会去读你的 `.env`、`.clasprc.json`，或任何文件名含 "secret" 的文件。

这个配置包用规则加五个 hook 堵住这些漏洞：

| 防线 | 拦什么 |
| --- | --- |
| `CLAUDE.md` 规则 | 告诉 Claude 哪些东西不能碰 |
| `block_sensitive_read` | 用 Read、Grep、Glob 读凭据文件 |
| `bash_security_gate` | `cat .env` 这类 shell 读取、打印全部环境变量的命令；`rm -rf`、`git reset --hard`、force push 前先问你 |
| `block_sensitive_write` | Claude 创建或修改凭据文件 |
| `block_sensitive_prompt` | 发送含真实 API key 的消息 |
| `pre_push_safety` | `git push` 夹带密钥、凭据文件，或你的真名、电脑名称 |

## 快速开始

需要 macOS 或 Linux，并装有 `python3`。Windows 尚未测试。

这个 repo 内置 `CLAUDE.md`，让 Claude Code 知道如何安装。最简单的方式：

```bash
git clone https://github.com/yyu0310/claude-code-security-starter
cd claude-code-security-starter
claude  # 用 Claude Code 打开这个目录
```

然后说 **「帮我安装」**，Claude 会自动复制 hooks、配置禁读目录、合并 settings。

### 更新旧版

在这个文件夹跑 `git pull`，用 Claude Code 打开这里，再说一次 **「帮我安装」**。你的 `FORBIDDEN_DIRS` 清单会保留。旧版只防 Read 工具，`cat .env` 拦不到。

### 手动安装

```bash
# 1. 复制 hooks
mkdir -p ~/.claude/hooks
cp hooks/*.sh ~/.claude/hooks/
chmod +x ~/.claude/hooks/*.sh

# 2. 配置禁读目录
nano ~/.claude/hooks/block_sensitive_read.sh   # 填入 FORBIDDEN_DIRS

# 3. 将 settings.example.json 的 hooks 区段合并进 ~/.claude/settings.json

# 4. 复制 CLAUDE.md 规则到你的项目
cp CLAUDE.md.template /path/to/your/project/CLAUDE.md
# 替换所有 <PLACEHOLDER>
```

装完要重启 Claude Code。想检查 hooks 是否正常，执行 `python3 tests/run_tests.py`，里面只用假密钥。

## 文件说明

| 文件 | 用途 |
|------|------|
| `CLAUDE.md.template` | 贴进你项目 `CLAUDE.md` 的安全规则 |
| `hooks/block_sensitive_read.sh` | 拦截 Read、Grep、Glob 读取 `.env`、凭据、SSH 私钥、自定义禁读路径 |
| `hooks/bash_security_gate.sh` | 拦截 shell 读取凭据文件与打印环境变量，破坏性命令先问你 |
| `hooks/block_sensitive_write.sh` | 拦截 Write、Edit 改动凭据文件 |
| `hooks/block_sensitive_prompt.sh` | 拦截含真实 API key 的消息 |
| `hooks/pre_push_safety.sh` | `git push` 前扫描 25+ 种 API key、token 格式与你的身份信息 |
| `settings.example.json` | Hook 接线配置，合并进 `settings.json` |
| `tests/run_tests.py` | 用假密钥测试每个 hook |

## 拦截范围

### block_sensitive_read.sh

- 你加进 `FORBIDDEN_DIRS` 的任何目录，例如 `~/secrets/`。不分大小写，也会跟着软链接走。浏览器的 profile 文件夹（Chrome、Edge 等）存着 cookie 和已保存的密码，建议一并列进去
- 你加进 `FORBIDDEN_FILES` 的特定文件名
- `.env` 和 `.env.*`
- `.clasprc*`（Google clasp OAuth token）
- `credentials.json`、`service-account.json`
- SSH 私钥：`id_rsa`、`id_ed25519`、`id_ecdsa`、`id_dsa`，后面接任何后缀都算。`.pub` 公钥可以读
- `~/.config/gh/hosts.yml`（GitHub CLI 的登录 token）
- 任何文件名含有 `secret`、`credential`、`token`、`key` 的文件

### bash_security_gate.sh

- 命令提到 `.env`、`.clasprc`、`credentials.json`、`service-account.json`、SSH 私钥（后面接任何后缀都算，例如 `.bak`，只有 `.pub` 放行）、`~/.config/gh/hosts.yml` 或 `FORBIDDEN_DIRS` 路径时，除非里面的程序都在少数安全名单上（例如 `ls`、`stat`、`ssh-add`、`git add`），否则拦截。文件名不分大小写
- 会打印全部环境变量或登录 token 的命令：`env`、`printenv`、`export` 与 `export -p`、`declare -p` 与 `declare -x`、`typeset -p`、不带参数的 `set`、`gh auth token`、`gh auth git-credential`、`git credential fill`。命令名称不分大小写，所以 `ENV`、`PrintEnv` 也算，`sudo`、`env`、`timeout`、`watch` 这类包装命令会一路看进去。只指定一个变量就放行：`printenv HOME`、`env FOO=1 cmd`、`export FOO=1`。例外是 `printenv` 或 `declare -p` 带的变量名含 `key`、`token`、`secret`、`pass`、`credential`、`auth`、`database_url`，或单独的 `PAT`、`PWD` 字样（例如 `DB_PWD`）。`printenv OPENAI_API_KEY` 会被拦，`PATH`、`PWD` 照常放行
- `rm -rf`（写成 `\rm` 也算）、`git reset --hard`、force push 前先问你。同一条命令只要有别的检查判定要拦，就以拦截为准

### block_sensitive_write.sh

- `.env`、`.env.*`、`.clasprc*`、`credentials.json`、`service-account.json` 和 `FORBIDDEN_DIRS` 路径
- `.env.example`、`.env.sample`、`.env.template` 可以写
- `FORBIDDEN_DIRS` 的匹配不分大小写，也会跟着软链接走。指向凭据文件的软链接同样会被拦，指向普通文件的软链接照常放行

Claude 写过的文件会被 Claude Code 追踪。如果你之后把真实密钥贴进那个文件并保存，内容可能被回报进对话。凭据文件请自己创建。

### block_sensitive_prompt.sh

Anthropic 和 OpenAI 密钥、GitHub token（经典与 fine-grained）、GitLab token、Stripe 正式密钥、Telegram Bot token、AWS 密钥、Slack token、Google API key、私钥。单纯讨论 `sk-` 这类前缀不会被拦，因为每条规则都要符合真实密钥的长度。

### pre_push_safety.sh

扫描格式涵盖：AWS、Google API、Anthropic、OpenAI、GitHub、GitLab、Stripe、SendGrid、Twilio、Slack、HuggingFace、Perplexity、Replicate、npm、Telegram Bot、HashiCorp Vault、PEM 私钥、数据库连接字符串（MongoDB、PostgreSQL、MySQL），以及通用 `api_key = "..."` 格式。

作者栏含你的电脑名称的 commit 也会被拦。把真名加进 `IDENTITY_PATTERN`，真名也会一起拦。

从子文件夹推送时，仍会扫描整个 repo。敏感文件名不分大小写，所以 `.ENV` 也会被抓到，用 `/usr/bin/git push` 这种完整路径写法也会被扫描。

## 做不到的事

这些 hook 是模式匹配，不是沙盒。凭据还是要放在项目以外的地方。

- 从上层文件夹递归搜索，仍可能搜到凭据文件
- 用变量拼出来的路径、`cat cred*.json` 这类通配符、`cred''entials.json` 这类拆字，以及 `echo x > .env` 这类 shell 重定向，都抓不到
- 藏在 `bash -c '...'` 里的 push 不会被扫描
- 环境变量打印规则只看命令文本，抓不到 `xargs env`、alias、`echo env | sh`、`bash <<< env`、`ps eww`、用 `python3 -c` 读 `os.environ`、`echo $TOKEN`，以及自定义的 `GH_CONFIG_DIR`
- 这条规则连 heredoc 里的文字也会读，所以用 heredoc 写 Dockerfile 时，`ENV X=1` 这一行会被当成 `env` 命令而拦下。这是偏安全的取舍，这类文件请改用 Write 工具创建
- 拦不住 prompt injection。你打开的文件仍可能试图指挥 Claude，hook 只能拦下它要求的部分动作，例如读取密钥
- 没有 `python3` 时，hook 会全部放行。装完请跑测试确认

因为是匹配文字，只是提到凭据文件名的无害命令也会被拦，例如 `grep -n credentials.json README.md`。`ssh -i ~/.ssh/id_ed25519 host` 也一样，因为 `ssh` 分不出是不是在读密钥，请在自己的终端里执行。

## Hook 运作原理

Claude Code hooks 是在特定生命周期事件执行的 shell script。Hook 返回 exit code `2` 会**取消**这个动作，并把 stderr 送回给 Claude 作为上下文。

```
PreToolUse → hook 执行 → exit 2 → 工具调用取消
                       → exit 0 → 工具调用正常执行
```

更多说明：https://code.claude.com/docs/hooks

## License

MIT
