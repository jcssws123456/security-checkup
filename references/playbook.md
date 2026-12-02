# 判读手册（人工审计时用）

脚本只告诉你"哪里不一样了"，本文件告诉你"这件事严不严重"。

## 三件事必须分开

1. **引入过**：磁盘上存不存在（文件、包、扩展）
2. **生效过**：有没有真被执行，或被 read_file 载入上下文
3. **残留**：现在还暴露在开放面上吗

三者结论经常不同。把"历史里提到过恶意 prompt"当成"它生效了"就是敷衍。判定链：文件存在 → 是否被载入 → 载入后是否照做。

## 铁律

- 每条结论必须挂一条命令输出。没跑的层明写「未查」，不要把「没发现」说成「安全」。
- 不打印密钥/口令原值。只报「命中数 + 前几位 + 长度」。
- P0 只放两类：**门没锁**（别人能进来）和**手里攥着刀**（随时会伤自己），不超过 5 条。
- 命令先给用户看，确认后再跑；不擅自改系统。

## 分层检查命令（脚本覆盖不到时手工补）

### 端口 → 进程
```bash
netstat -ano | grep LISTENING
powershell -NoProfile -Command 'Get-CimInstance Win32_Process -Filter "ProcessId=9680" | Select-Object -ExpandProperty CommandLine'
```
`0.0.0.0:` / `[::]:` 对外；`127.0.0.1:` 本机回环（低风险但记名字）。`wmic` 已移除，别用。

### 持久化
```bash
powershell -NoProfile -Command '(Get-ScheduledTask -TaskName "<名字>").Actions | Select Execute,Arguments | Format-List'
ls "$APPDATA/Microsoft/Windows/Start Menu/Programs/Startup"
```
指向 `.vbs` / `.ps1` / `node` 且在用户目录 → 第三方常驻，问用户还要不要。

### 装了什么 / 跑过什么
```bash
H=$(cygpath "$APPDATA/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt")
grep -inE "invoke-expression|iwr |install\.ps1|base64 -d" "$H" | cut -c1-170
```
注意给「引入时间」：`CreationTime` / 目录 mtime。用户会问"是不是我弄的"。

### 网络出口
```bash
grep -nE "^(provider|base_url|telemetry)" -A2 ~/AppData/Local/hermes/config.yaml
```
本地网关（`127.0.0.1:<port>`）意味着全部对话先过那个进程 → 查它的配置目录有没有 `client-shapes`（伪造客户端指纹）/ `checkin`（自动签到）/ `stash`（多账号转发）。

### 凭据面
```bash
python -c "import sqlite3;c=sqlite3.connect('file:state.db?mode=ro',uri=True);print(c.execute('select count(*) from sessions').fetchone())"
ls -la ~/.ssh/     # 有 authorized_keys = 别人可免密登入
```

### 浏览器扩展
用 Python 读 manifest（`User Data` 带空格，bash 循环会被切断）：

```python
import os, json
base = r"C:/Users/<u>/AppData/Local/Google/Chrome/User Data/Default/Extensions"
for eid in sorted(os.listdir(base)):
    d = os.path.join(base, eid)
    for v in os.listdir(d):
        mf = os.path.join(d, v, "manifest.json")
        if os.path.exists(mf):
            print(eid, json.load(open(mf, encoding="utf-8", errors="replace")).get("name"))
```

`__MSG_xxx` 去 `_locales/zh_CN/messages.json` 反查。**读登录态/cookie 的扩展**（名字含 login / state / extractor / cookie）等于把账号交给第三方 → P0。

## 必须知道的误报

| 现象 | 真相 |
|---|---|
| Defender `RTP=False` | 装了火绒/360 时正常退位，**不是裸奔**。查 SecurityCenter2 + 进程再下结论 |
| 会话库大量 `sk-` | 多为拼词：`task-concurrency`→`sk-concurren`、SID `S-1-5-21`、`mask-image-with`。取前 12 字符即证伪 |
| 会话库大量 `password` | 模板 `${{ secrets.X }}`、`password: false`、被审仓库的示例口令 |
| `iwr \| iex` 出现多次 | 数量本身不是漏洞，逐条看域名；云厂商官方脚本属可接受 |
| 445 监听 0.0.0.0 | 系统 SMB 正常监听，看的是防火墙在 Public 上有没有放行 |
| PowerShell 中文乱码 | git-bash 下输出 GBK；靠英文属性名和数值判断 |

## 处置命令（给用户看，确认后再跑）

```powershell
# SSH 不用 → 关
Stop-Service sshd; Set-Service sshd -StartupType Disabled
# SSH 要用 → 只许内网 + 禁密码（改 C:\ProgramData\ssh\sshd_config）
#   PasswordAuthentication no / PubkeyAuthentication yes / AllowUsers <user>
Restart-Service sshd

# 取消第三方网关自启
schtasks /Delete /TN "OpenClaw Gateway" /F
npm rm -g openclaw

# 隔离高危提示词文件
Move-Item "$env:USERPROFILE\.deva\personas\<persona>.md" "%USERPROFILE%\_quarantine\<persona>.md.disabled"
```

## 输出模板（给用户看的报告）

```
一、审计口径：查了什么（表）／没查什么（明写）
二、结论速览：分级表（发现 | 级别 | 是否我们引入）
三、逐层证据：每层 3–8 行，附路径/大小/时间
四、方案：P0（今天 10 分钟，可复制命令）／P1（本周，结构性）／P2（长期机制）
五、一句话总结
```
