# claude-code-security-starter

[English](README.md) | 繁體中文 | [简体中文](README.zh-CN.md)

Claude Code 新手資安設定包。CLAUDE.md 規則加上預建 hooks，在憑證外洩前就擋下來。

## 先看這支影片（建議）

[![Claude Code Hooks 教學](https://img.youtube.com/vi/2pM-7fBXc_M/maxresdefault.jpg)](https://www.youtube.com/watch?v=2pM-7fBXc_M)

## 為什麼需要這個

Claude Code 每次讀取檔案，內容都會送到 Anthropic 伺服器。預設沒有任何防護，只要你或 Claude 不小心問到，它就會去讀你的 `.env`、`.clasprc.json`，或任何檔名含 "secret" 的檔案。

這個設定包用規則加五支 hook 堵住這些漏洞：

| 防線 | 擋什麼 |
| --- | --- |
| `CLAUDE.md` 規則 | 告訴 Claude 哪些東西不能碰 |
| `block_sensitive_read` | 用 Read、Grep、Glob 讀憑證檔 |
| `bash_security_gate` | `cat .env` 這類 shell 讀取、傾印全部環境變數的指令；`rm -rf`、`git reset --hard`、force push 前先問你 |
| `block_sensitive_write` | Claude 建立或修改憑證檔 |
| `block_sensitive_prompt` | 送出含真實 API key 的訊息 |
| `pre_push_safety` | `git push` 夾帶金鑰、憑證檔，或你的真名、電腦名稱 |

## 快速開始

需要 macOS 或 Linux，並裝有 `python3`。Windows 尚未測試。

這個 repo 內建 `CLAUDE.md`，讓 Claude Code 知道怎麼安裝。最簡單的方式：

```bash
git clone https://github.com/yyu0310/claude-code-security-starter
cd claude-code-security-starter
claude  # 用 Claude Code 開啟這個目錄
```

然後說 **「幫我安裝」**，Claude 會自動複製 hooks、設定禁讀目錄、合併 settings。

### 更新舊版

在這個資料夾跑 `git pull`，用 Claude Code 開啟這裡，再說一次 **「幫我安裝」**。你的 `FORBIDDEN_DIRS` 清單會保留。舊版只防 Read 工具，`cat .env` 擋不到。

### 手動安裝

```bash
# 1. 複製 hooks
mkdir -p ~/.claude/hooks
cp hooks/*.sh ~/.claude/hooks/
chmod +x ~/.claude/hooks/*.sh

# 2. 設定你的禁讀目錄
nano ~/.claude/hooks/block_sensitive_read.sh   # 填入 FORBIDDEN_DIRS

# 3. 將 settings.example.json 的 hooks 區段合併進 ~/.claude/settings.json

# 4. 複製 CLAUDE.md 規則到你的專案
cp CLAUDE.md.template /path/to/your/project/CLAUDE.md
# 替換所有 <PLACEHOLDER>
```

裝完要重開 Claude Code。想檢查 hooks 是否正常，執行 `python3 tests/run_tests.py`，裡面只用假金鑰。

## 檔案說明

| 檔案 | 用途 |
|------|------|
| `CLAUDE.md.template` | 貼進你專案 `CLAUDE.md` 的資安規則 |
| `hooks/block_sensitive_read.sh` | 攔截 Read、Grep、Glob 讀取 `.env`、憑證、SSH 私鑰、自訂禁讀路徑 |
| `hooks/bash_security_gate.sh` | 攔截 shell 讀取憑證檔與傾印環境變數，破壞性指令先問你 |
| `hooks/block_sensitive_write.sh` | 攔截 Write、Edit 改動憑證檔 |
| `hooks/block_sensitive_prompt.sh` | 攔截含真實 API key 的訊息 |
| `hooks/pre_push_safety.sh` | `git push` 前掃描 25+ 種 API key、token 格式與你的身分資訊 |
| `settings.example.json` | Hook 接線設定，合併進 `settings.json` |
| `tests/run_tests.py` | 用假金鑰測試每支 hook |

## 攔截範圍

### block_sensitive_read.sh

- 你加進 `FORBIDDEN_DIRS` 的任何目錄，例如 `~/secrets/`。不分大小寫，也會跟著 symlink 走。瀏覽器的 profile 資料夾（Chrome、Edge 等）存著 cookie 和已儲存的密碼，建議一併列進去
- 你加進 `FORBIDDEN_FILES` 的特定檔名
- `.env` 和 `.env.*`
- `.clasprc*`（Google clasp OAuth token）
- `credentials.json`、`service-account.json`
- SSH 私鑰：`id_rsa`、`id_ed25519`、`id_ecdsa`、`id_dsa`，後面接任何字尾都算。`.pub` 公鑰可以讀
- `~/.config/gh/hosts.yml`（GitHub CLI 的登入 token）
- 任何檔名含有 `secret`、`credential`、`token`、`key` 的檔案

### bash_security_gate.sh

- 指令提到 `.env`、`.clasprc`、`credentials.json`、`service-account.json`、SSH 私鑰（後面接任何字尾都算，例如 `.bak`，只有 `.pub` 放行）、`~/.config/gh/hosts.yml` 或 `FORBIDDEN_DIRS` 路徑時，除非裡面的程式都在少數安全名單上（例如 `ls`、`stat`、`ssh-add`、`git add`），否則攔截。檔名不分大小寫
- 會印出全部環境變數或登入 token 的指令：`env`、`printenv`、`export` 與 `export -p`、`declare -p` 與 `declare -x`、`typeset -p`、不帶參數的 `set`、`gh auth token`、`gh auth git-credential`、`git credential fill`。指令名稱不分大小寫，所以 `ENV`、`PrintEnv` 也算，`sudo`、`env`、`timeout`、`watch` 這類包裝指令會一路看進去。只指定一個變數就放行：`printenv HOME`、`env FOO=1 cmd`、`export FOO=1`。例外是 `printenv` 或 `declare -p` 帶的變數名含 `key`、`token`、`secret`、`pass`、`credential`、`auth`、`database_url`，或單獨的 `PAT`、`PWD` 字樣（例如 `DB_PWD`）。`printenv OPENAI_API_KEY` 會被擋，`PATH`、`PWD` 照常放行
- `rm -rf`（寫成 `\rm` 也算）、`git reset --hard`、force push 前先問你。同一條指令只要有別的檢查判定要擋，就以擋下為準

### block_sensitive_write.sh

- `.env`、`.env.*`、`.clasprc*`、`credentials.json`、`service-account.json` 和 `FORBIDDEN_DIRS` 路徑
- `.env.example`、`.env.sample`、`.env.template` 可以寫
- `FORBIDDEN_DIRS` 的比對不分大小寫，也會跟著 symlink 走。指向憑證檔的 symlink 同樣會被擋，指向一般檔案的 symlink 照常放行

Claude 寫過的檔案會被 Claude Code 追蹤。如果你之後把真實金鑰貼進那個檔案並存檔，內容可能被回報進對話。憑證檔請自己建立。

### block_sensitive_prompt.sh

Anthropic 和 OpenAI 金鑰、GitHub token（傳統與 fine-grained）、GitLab token、Stripe 正式金鑰、Telegram Bot token、AWS 金鑰、Slack token、Google API key、私鑰。單純討論 `sk-` 這類前綴不會被擋，因為每條規則都要符合真實金鑰的長度。

### pre_push_safety.sh

掃描格式涵蓋：AWS、Google API、Anthropic、OpenAI、GitHub、GitLab、Stripe、SendGrid、Twilio、Slack、HuggingFace、Perplexity、Replicate、npm、Telegram Bot、HashiCorp Vault、PEM 私鑰、資料庫連線字串（MongoDB、PostgreSQL、MySQL），以及通用 `api_key = "..."` 格式。

作者欄含你的電腦名稱的 commit 也會被擋。把真名加進 `IDENTITY_PATTERN`，真名也會一起擋。

從子資料夾推送時，仍會掃描整個 repo。敏感檔名不分大小寫，所以 `.ENV` 也會被抓到，用 `/usr/bin/git push` 這種完整路徑寫法也會被掃描。

## 做不到的事

這些 hook 是樣式比對，不是沙盒。憑證還是要放在專案以外的地方。

- 從上層資料夾遞迴搜尋，仍可能搜到憑證檔
- 用變數組出來的路徑、`cat cred*.json` 這類萬用字元、`cred''entials.json` 這類拆字，以及 `echo x > .env` 這類 shell 重導向，都抓不到
- 藏在 `bash -c '...'` 裡的 push 不會被掃描
- 環境變數傾印規則只看指令文字，抓不到 `xargs env`、alias、`echo env | sh`、`bash <<< env`、`ps eww`、用 `python3 -c` 讀 `os.environ`、`echo $TOKEN`，以及自訂的 `GH_CONFIG_DIR`
- 這條規則連 heredoc 內的文字也會讀，所以用 heredoc 寫 Dockerfile 時，`ENV X=1` 這一行會被當成 `env` 指令而擋下。這是偏安全的取捨，這類檔案請改用 Write 工具建立
- 擋不住 prompt injection。你打開的檔案仍可能試圖指揮 Claude，hook 只能攔下它要求的部分動作，例如讀取金鑰
- 沒有 `python3` 時，hook 會全部放行。裝完請跑測試確認

因為是比對文字，只是提到憑證檔名的無害指令也會被擋，例如 `grep -n credentials.json README.md`。`ssh -i ~/.ssh/id_ed25519 host` 也一樣，因為 `ssh` 分不出是不是在讀金鑰，請在自己的終端機執行。

## Hook 運作原理

Claude Code hooks 是在特定生命週期事件執行的 shell script。Hook 回傳 exit code `2` 會**取消**這個動作，並把 stderr 送回給 Claude 作為上下文。

```
PreToolUse → hook 執行 → exit 2 → 工具呼叫取消
                       → exit 0 → 工具呼叫正常執行
```

更多說明：https://code.claude.com/docs/hooks

## License

MIT
