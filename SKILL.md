---
name: security-checkup
description: 安全检查：Windows 主机与人机协作痕迹的月度风险巡检。
version: 1.0.0
author: Hermes Agent
license: MIT
platforms: [windows]
metadata:
  hermes:
    tags: [security, audit, windows, checkup]
    related_skills: []
---

# 安全检查（Security Checkup）

对 Windows 主机做一次可复现的安全体检，产出**带证据的报告 + 可对比的快照**。
覆盖九类面：监听端口、自启项、计划任务、浏览器扩展、杀软与防火墙、SSH 暴露面、全局包、敏感目录、Hermes 自身（cron/技能）。

不做的事：不做内存取证、不抓包、不扫描内网、不修改任何系统设置。**只读**。

## When to Use

- 用户说"体检""安全检查""查一下有没有风险""最近装的东西安不安全"
- 装完新工具、跑完第三方脚本、换过网络环境之后
- 每月固定一次（配合 cron 或手动）

Don't use for：单点故障排查（用 `systematic-debugging`）、代码级安全审计（用 `requesting-code-review`）、渗透测试（用 `挖洞技能` 且必须有授权）。

## How to Run

```powershell
# 主巡检：出报告 + 存快照 + 与上次快照做差异对比
powershell -NoProfile -ExecutionPolicy Bypass -File "<skill_dir>\scripts\checkup.ps1"

# 只看差异（最近两次快照对比，不重扫）
powershell -NoProfile -ExecutionPolicy Bypass -File "<skill_dir>\scripts\checkup.ps1" -DiffOnly
```

通过 `terminal` 调用：`terminal(command='powershell -NoProfile -ExecutionPolicy Bypass -File "C:/.../security-checkup/scripts/checkup.ps1"', timeout=180)`

输出三样东西：

| 产物 | 路径 |
|---|---|
| 人读报告 | `<输出目录>\reports\<时间戳>.txt` |
| 机器快照 | `<输出目录>\snapshots\<时间戳>.json` |
| 终端摘要 | 分级 FINDINGS 表 + DELTA（新增项） |

## 检查项与判据

| # | 检查项 | 判 HIGH 的条件 |
|---|---|---|
| 1 | 监听端口 | `0.0.0.0`/`::` 上有非白名单端口（尤其 22/445/3389/5900） |
| 2 | 计划任务 | 非 Microsoft 路径且有新增/启用的任务 |
| 3 | 开机自启 | HKCU/HKLM Run 键出现白名单外条目 |
| 4 | 浏览器扩展 | Chrome/Edge 出现白名单外的扩展，或名字含 `login/cookie/token/state extractor` |
| 5 | 杀软 | 既无 Defender 实时保护、也无第三方 AV 进程在跑 |
| 6 | 防火墙 | 入站 Allow 规则 `Profile=Any` 且指向高风险端口 |
| 7 | SSH | sshd Running 且 `PasswordAuthentication` 生效为 yes 且监听非 127.0.0.1 |
| 8 | 全局包 | `npm -g` / `pip` 出现白名单外包 |
| 9 | 敏感目录 | `.ssh \| .aws \| .deva \| .openclaw \| .config/magpie` 近 7 天被改动 |
| 10 | Hermes 自身 | cron 任务数 > 0（需人工确认是否为用户所建） |

白名单与 2026-12-02 基线见 `references/baseline.md`。新增项先当"需确认"，确认后写回基线。

## Procedure

1. 跑 `checkup.ps1`，拿到 FINDINGS 与 DELTA。→ 完成判据：报告文件存在且非空。
2. 对每条 HIGH 逐项取证（`netstat -ano` 查 PID → `Get-CimInstance Win32_Process` 查命令行）。→ 完成判据：每个 HIGH 都有"进程名 + 完整命令行 + 监听地址"三要素。
   判读细则、误报对照表、处置命令见 `references/playbook.md`。
3. 与 `references/baseline.md` 比对，区分「历史已知」与「本次新增」。→ 完成判据：每条都能归入已知/新增。
4. 按 `references/baseline.md` 的处置手册给命令，**先给用户看，等确认再执行**。→ 完成判据：没有未经确认的写操作。
5. 用户确认修完后重跑一次，DELTA 应为空。→ 完成判据：重跑后对应 HIGH 消失。

## Pitfalls

- **Defender 显示关闭 ≠ 中毒**。装了火绒/360 等第三方 AV 时 Defender 会自动退位，属正常。判据是"有没有任何一个 AV 在跑"，不是"Defender 开没开"。
- **`Get-MpPreference` 报 0x800106ba** 就是 Defender 被接管的典型症状，不代表系统坏。
- **PowerShell 中文乱码**：脚本已设 `[Console]::OutputEncoding = UTF8`；若仍乱码，读报告文件而不是看终端。
- **扩展名是 `__MSG_extName__`**：需要用 `_locales/<lang>/messages.json` 反查，脚本已处理；查不到就报 ID 让用户自己去 `chrome://extensions` 看。
- **`Get-ScheduledTask` 会很慢**（10–30s），别误判为卡死。
- **别把 `127.0.0.1` 监听当风险**：本地回环只有本机进程能连，风险等级为 LOW。
- **不要把白名单写成"永不报警"**：用户装了新东西就该响，响完确认后写回基线。
- **脚本必须存成 UTF-8 带 BOM**：`$OutDir` 若含中文路径，PowerShell 5.1 读无 BOM 的 UTF-8 脚本会按 ANSI 解码 → 会真的创建出乱码目录名。重写脚本时用 `open(path, 'w', encoding='utf-8-sig', newline='\r\n')`。
- **快照按文件名排序，不按 mtime**：手工改快照会刷新 mtime，导致"新旧"颠倒、diff 报幻影变化。文件名就是时间戳。
- **diff 解析失败必须显式报错**：`ConvertFrom-Json` 失败后属性变空值，会把"新增项"算成"无变化"，是最危险的漏报源。脚本已加 `DELTA ERROR` 分支，别删掉它。
- **445 是系统 SMB**，不算 HIGH；真正该看的是它在 Public profile 上有没有被防火墙放行。

## Verification

- 报告文件 `reports/<日期>.txt` 存在，含 10 个检查项小节
- 快照 JSON 能被 `Get-Content -Raw | ConvertFrom-Json` 解析
- 第二次运行时 `-DiffOnly` 输出为空或仅列出真实变化
- 三要素取证抽查 1 条 HIGH，与 `netstat -ano` 手工结果一致
