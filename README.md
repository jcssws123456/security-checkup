# security-checkup · Windows 安全检查

一个**只读、离线**的 Windows 主机体检脚本：查监听端口、开机自启、计划任务、浏览器扩展、
杀软/防火墙、SSH 暴露面、全局 CLI、敏感目录，输出**分级报告 + 可对比快照**。

给 AI agent（Hermes / Claude Code / Codex 等）用也行，纯手动双击 `run.bat` 也行。

> 它不修东西，只告诉你「哪里门没锁」。修不修、怎么修，你决定。

## 它查什么

| # | 检查项 | 判 HIGH 的条件 |
|---|---|---|
| 1 | 监听端口 | `0.0.0.0`/`::` 上出现 22/3389/5900/6379 等高风险端口 |
| 2 | 计划任务 | 非 Microsoft 路径下、名字像 gateway/watch/remote 且处于启用状态 |
| 3 | 开机自启 | Run 键（HKCU/HKLM/Wow6432Node）全部列出 |
| 4 | 浏览器扩展 | 名字命中 `login / cookie / token / state extract / scraper / harvest` |
| 5 | 杀软 | Defender 实时保护关 **且** 没有第三方 AV 进程（真裸奔） |
| 6 | 防火墙 | 第三方入站规则在 `Profile=Any` 上放行 |
| 7 | SSH | `sshd` 在跑 + 密码认证生效 |
| 8 | 全局 CLI | `npm ls -g` 清单 |
| 9 | 敏感目录 | `.ssh / .aws / .deva / .openclaw / .config/magpie` 近 7 天变动 |
| 10 | Hermes 自身 | cron 任务数 |

外加：PowerShell 历史里「下载即执行」命令计数（`iwr ... | iex`）。

## 快速开始

```powershell
# 在仓库根目录
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\checkup.ps1
```

或者双击 `run.bat`。

- 报告：`%USERPROFILE%\security-checkup\reports\<时间戳>.txt`
- 快照：`%USERPROFILE%\security-checkup\snapshots\<时间戳>.json`
- 换位置：`-OutDir "D:\somewhere"`
- 只看变化：`-DiffOnly`

输出示例见 [`docs/example-report.txt`](docs/example-report.txt)。

## 第二次跑才有意思

脚本会把每次结果存成快照，下次自动对比，只报**变化**：

```
DELTA + extensions : Chrome:xxxx:某扩展      ← 新装了扩展
DELTA + ports     : 8080/node                ← 新开了端口
DELTA ~ sshd_pwauth : yes(default) -> no     ← 你把 SSH 密码认证关了
DELTA: none (no change since last snapshot)  ← 干净
```

配合每月跑一次，等于给自己装了个「环境变更告警」。

## 装进 AI agent

### Hermes

```
%LOCALAPPDATA%\hermes\profiles\<profile>\skills\security-checkup\
```
然后对 agent 说「安全检查」「体检」。

### Claude Code / Codex / OpenCode

把仓库放进项目，在 `CLAUDE.md` / `AGENTS.md` 里加：

```
## 安全检查
需要体检本机安全时，读 skills/security-checkup/SKILL.md 并按其流程执行，
脚本为 skills/security-checkup/scripts/checkup.ps1。
```

或者直接说：「跑一下 `scripts\checkup.ps1`，按 SKILL.md 的规则解释给我听」。

## 第一次跑会报一堆，这不是 bug

基线默认是空的——脚本还不认识你装的软件。逐条确认：

- 是我自己装的 / 系统自带的 → 写进 `references/baseline.md`（模板见 `baseline.example.md`）
- 我不认识 → 那才是要查的

确认过一轮之后，就只有新增项才会响了。

## 已知误报（先看这个再下结论）

| 现象 | 真相 |
|---|---|
| Defender 实时保护 = False | 装了火绒/360 等第三方杀软时自动退位，**不是裸奔** |
| `Get-MpPreference` 报 `0x800106ba` | 同上，Defender 被接管 |
| 445 监听 `0.0.0.0` | 系统 SMB 正常行为，看的是 Public 配置有没有放行 |
| `iwr ... \| iex` 出现在历史里 | 数量不是漏洞，逐条看域名 |
| 扩展名 `__MSG_extName__` | 需要去 `_locales` 反查，脚本已处理 |
| 中文乱码 | git-bash 里跑 PowerShell 的编码问题，直接看报告文件 |

完整判读手册：[`references/playbook.md`](references/playbook.md)

## 安全声明

- **只读**：不改注册表、不改服务、不装/卸任何东西
- **离线**：不发任何网络请求，报告只写本地磁盘
- **不需要管理员**：普通 PowerShell 即可（个别防火墙规则可能读不全，属正常）
- 不收集、不上报任何数据

## 目录结构

```
security-checkup/
├── SKILL.md                      # agent 读的规范：判据、流程、坑
├── scripts/checkup.ps1           # 巡检脚本（核心）
├── references/
│   ├── baseline.example.md       # 白名单模板
│   └── playbook.md               # 判读手册 + 误报表 + 处置命令
├── docs/example-report.txt       # 报告示例
├── run.bat                       # 双击即跑
└── VERSION
```

## 已验证环境

Windows 11 25H2 · Windows PowerShell 5.1 · 无管理员权限 · 单次约 17 秒。

## License

MIT
