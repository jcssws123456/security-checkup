param(
    [switch]$DiffOnly,
    [string]$OutDir
)

$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}

# 输出目录：优先用传入的 -OutDir；否则 D:\hermes存储\security（存在则用），否则 %USERPROFILE%\security-checkup
if (-not $OutDir) {
    $OutDir = if (Test-Path 'D:\hermes存储') { 'D:\hermes存储\security' } else { Join-Path $env:USERPROFILE 'security-checkup' }
}
$Root    = $OutDir
$SnapDir = Join-Path $Root 'snapshots'
$RepDir  = Join-Path $Root 'reports'
New-Item -ItemType Directory -Force -Path $SnapDir, $RepDir | Out-Null

function Get-Snaps { Get-ChildItem $SnapDir -Filter '*.json' | Sort-Object Name -Descending }

function Show-Diff($a, $b) {
    if (-not $a -or -not $b) { Write-Output 'DELTA: (no previous snapshot)'; return }
    try {
        $old = Get-Content $a.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        $new = Get-Content $b.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Write-Output "DELTA ERROR: snapshot parse failed - $($_.Exception.Message)"
        return
    }
    if (-not $old -or -not $new) { Write-Output 'DELTA ERROR: snapshot empty after parse'; return }
    $changed = $false
    foreach ($k in 'ports','tasks','runkeys','npm','extensions') {
        $o = @($old.$k); $n = @($new.$k)
        $added = $n | Where-Object { $_ -notin $o }
        if ($added) { $changed = $true; Write-Output "DELTA + $k : $($added -join ', ')" }
    }
    foreach ($k in 'sshd_pwauth','av_rtp','firewall_any') {
        if ("$($old.$k)" -ne "$($new.$k)") { $changed = $true; Write-Output "DELTA ~ $k : $($old.$k) -> $($new.$k)" }
    }
    if (-not $changed) { Write-Output 'DELTA: none (no change since last snapshot)' }
}

if ($DiffOnly) {
    $all = Get-Snaps
    if ($all.Count -lt 2) { Write-Output 'Need at least 2 snapshots to diff.'; exit 0 }
    Show-Diff $all[1] $all[0]
    exit 0
}

$findings = New-Object System.Collections.ArrayList
function Add-Finding($sev, $title, $evidence) {
    [void]$findings.Add([pscustomobject]@{ Sev = $sev; Title = $title; Evidence = $evidence })
}

# ---------- 1. listening ports ----------
$HighRiskPorts = 22,23,3389,5900,5985,5986,3306,5432,6379,9200,11211,27017
$ports = @()
try {
    foreach ($c in (Get-NetTCPConnection -State Listen)) {
        $pname = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        $wild  = ($c.LocalAddress -eq '0.0.0.0' -or $c.LocalAddress -eq '::')
        $ports += [pscustomobject]@{ port = $c.LocalPort; addr = $c.LocalAddress; proc = $pname; pid = $c.OwningProcess; wild = $wild }
    }
    foreach ($g in ($ports | Group-Object { "$($_.port)/$($_.proc)" })) {
        $one    = $g.Group[0]
        $isWild = @($g.Group | Where-Object wild).Count -gt 0
        $addrList = (@($g.Group | ForEach-Object { "$($_.addr):$($_.port)" }) | Sort-Object -Unique) -join ', '
        if (-not $isWild) { continue }
        if ($HighRiskPorts -contains $one.port) {
            Add-Finding 'HIGH' "port $($one.port) ($($one.proc)) exposed on all interfaces" "$addrList pid=$($one.pid)"
        } elseif ($one.port -eq 445) {
            Add-Finding 'MED' 'SMB (445) listening on all interfaces' "$addrList - system service; confirm firewall blocks 445 on Public profile"
        } elseif ($one.proc -and $one.proc -notmatch 'System|svchost|lsass|services|wininit') {
            Add-Finding 'INFO' "port $($one.port) ($($one.proc)) bound to all interfaces" $addrList
        }
    }
} catch { Add-Finding 'INFO' 'port scan failed' $_.Exception.Message }
$portKeys = @($ports | ForEach-Object { "$($_.port)/$($_.proc)" } | Sort-Object -Unique)

# ---------- 2. scheduled tasks ----------
$tasks = @()
try {
    foreach ($t in (Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '*Microsoft*' })) {
        $act = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; '
        $tasks += [pscustomobject]@{ name = $t.TaskName; state = "$($t.State)"; action = $act }
        if ("$($t.State)" -eq 'Disabled') { continue }   # 已禁用的任务不会运行，不算风险
        if ($t.TaskName -match 'gateway|agent|watch|sync|remote|backdoor|update') {
            Add-Finding 'MED' "scheduled task: $($t.TaskName) [$($t.State)]" $act
        }
    }
} catch {}

# ---------- 3. run keys ----------
$runkeys = @()
foreach ($rk in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
                  'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run')) {
    try {
        $item = Get-ItemProperty $rk -ErrorAction Stop
        foreach ($p in $item.PSObject.Properties) {
            if ($p.Name -notlike 'PS*') { $runkeys += "$rk | $($p.Name) = $($p.Value)" }
        }
    } catch {}
}

# ---------- 4. antivirus ----------
$avRtp = $null; $avNames = @()
try {
    $mp = Get-MpComputerStatus
    $avRtp = $mp.RealTimeProtectionEnabled
    $avNames += "Defender:RTP=$($mp.RealTimeProtectionEnabled)/AV=$($mp.AntivirusEnabled)"
} catch { $avNames += 'Defender:unavailable(0x800106ba=被第三方接管)' }
try {
    $hips = Get-Process | Where-Object { $_.ProcessName -match 'Hips|Huorong|usysdiag|QQPC|360|kxetray|avp' }
    foreach ($h in $hips) { $avNames += "3rdAV:$($h.ProcessName)" }
    if (-not $avRtp -and @($hips).Count -eq 0) {
        Add-Finding 'HIGH' 'no antivirus is actively protecting' 'Defender RTP off and no third-party AV process found'
    }
} catch {}

# ---------- 5. firewall: only surprising rules ----------
$fwAny = @()
try {
    foreach ($r in (Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop)) {
        if ("$($r.Profile)" -ne 'Any') { continue }
        $pf = ($r | Get-NetFirewallPortFilter)
        $lp = "$($pf.LocalPort)"
        $builtin = ("$($r.Group)" -match '^Microsoft|^@') -or ("$($r.DisplayName)" -match '核心网络|Core Networking|mDNS|WFD|Delivery Optimization|媒体基础')
        if (-not $builtin -and $lp -ne 'Any') { $fwAny += "$($r.DisplayName) | $($pf.Protocol)/$lp" }
    }
    $fwAny = @($fwAny | Sort-Object -Unique)
    if ($fwAny.Count -gt 0) {
        $show = ($fwAny | Select-Object -First 8) -join ' ; '
        if ($fwAny.Count -gt 8) { $show += " ; ...(+$($fwAny.Count - 8) more)" }
        Add-Finding 'MED' "$($fwAny.Count) third-party inbound rule(s) apply on Public networks" $show
    }
} catch {}

# ---------- 6. SSH ----------
$sshdState = 'not-installed'; $sshdPw = 'n/a'
try {
    $s = Get-Service sshd -ErrorAction Stop
    $sshdState = "$($s.Status)/$($s.StartType)"
    $cfgPath = 'C:\ProgramData\ssh\sshd_config'
    if (Test-Path $cfgPath) {
        $line = (Get-Content $cfgPath | Where-Object { $_ -match '^\s*PasswordAuthentication\s+' } | Select-Object -Last 1)
        $sshdPw = if ($line) { ($line.Trim() -split '\s+')[1] } else { 'yes(default)' }
    }
    if ($s.Status -eq 'Running' -and $sshdPw -match 'yes') {
        Add-Finding 'HIGH' 'SSH running with password auth' "service=$sshdState passwordauth=$sshdPw"
    }
} catch {}

# ---------- 7. global npm packages ----------
$npm = @()
try { $npm = @(npm ls -g --depth=0 2>$null | Select-Object -Skip 1 | ForEach-Object { ($_ -replace '^[^a-zA-Z@]*','').Trim() } | Where-Object { $_ }) } catch {}

# ---------- 8. browser extensions ----------
$exts = @()
foreach ($b in @(@{ n='Chrome'; p="$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Extensions" },
                 @{ n='Edge';   p="$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Extensions" })) {
    if (-not (Test-Path $b.p)) { continue }
    foreach ($d in (Get-ChildItem $b.p -Directory)) {
        $mf = (Get-ChildItem $d.FullName -Recurse -Filter 'manifest.json' -ErrorAction SilentlyContinue | Select-Object -First 1)
        $nm = '?'
        if ($mf) {
            try {
                $j = Get-Content $mf.FullName -Raw | ConvertFrom-Json
                $nm = $j.name
                if ($nm -like '__MSG_*') {
                    $loc = Join-Path $mf.DirectoryName '_locales'
                    if (Test-Path $loc) {
                        foreach ($lg in @('zh_CN','en','en_US')) {
                            $mp2 = Join-Path $loc "$lg\messages.json"
                            if (Test-Path $mp2) {
                                $msgs = Get-Content $mp2 -Raw | ConvertFrom-Json
                                $key = ($nm.Trim('_') -replace '^MSG_','').ToLower()
                                foreach ($pr in $msgs.PSObject.Properties) {
                                    if ($pr.Name.ToLower() -eq $key) { $nm = $pr.Value.message; break }
                                }
                                break
                            }
                        }
                    }
                }
            } catch {}
        }
        $exts += "$($b.n):$($d.Name):$nm"
        if ($nm -match 'login|cookie|token|state extract|scraper|harvest') {
            Add-Finding 'HIGH' "credential-scraping extension: $nm" "$($b.n) $($d.Name)"
        }
    }
}

# ---------- 9. sensitive dirs ----------
$sens = @()
foreach ($p in @("$env:USERPROFILE\.ssh", "$env:USERPROFILE\.aws", "$env:USERPROFILE\.deva", "$env:USERPROFILE\.openclaw", "$env:USERPROFILE\.config\magpie")) {
    if (Test-Path $p) {
        $newest = (Get-ChildItem $p -Recurse -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
        if ($newest) {
            $sens += "$p | newest=$(Split-Path $newest.FullName -Leaf) | $($newest.LastWriteTime.ToString('yyyy-MM-dd'))"
            if ($newest.LastWriteTime -gt (Get-Date).AddDays(-7)) {
                Add-Finding 'LOW' "sensitive dir changed in last 7d: $p" "$(Split-Path $newest.FullName -Leaf) $($newest.LastWriteTime)"
            }
        }
    }
}

# ---------- 10. Hermes cron ----------
$cronCount = 'n/a'
try {
    $cronOut = & hermes --profile tianmei cron list 2>$null
    $cronCount = @($cronOut | Where-Object { $_ -match '\d' }).Count
    if ($cronCount -gt 0) { Add-Finding 'MED' "Hermes has $cronCount cron entr(y/ies)" ($cronOut -join ' ; ') }
} catch {}

# ---------- 11. download-and-execute history ----------
$riskyHist = 0
try {
    $h = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (Test-Path $h) { $riskyHist = @(Select-String -Path $h -Pattern 'curl .*\| *(ba)?sh|iwr .*\| *iex|Invoke-Expression' -AllMatches).Count }
} catch {}
if ($riskyHist -gt 0) { Add-Finding 'INFO' "$riskyHist download-and-execute command(s) in PS history" 'Select-String ConsoleHost_history.txt -Pattern "iwr.*iex" | Select -Last 5' }

# ---------- snapshot ----------
$snap = [ordered]@{
    ts = (Get-Date).ToString('s'); ports = $portKeys; tasks = @($tasks | ForEach-Object { "$($_.name)|$($_.state)" })
    runkeys = $runkeys; npm = $npm; extensions = $exts
    sshd_state = $sshdState; sshd_pwauth = $sshdPw; av_rtp = $avRtp
    av_names = $avNames; firewall_any = $fwAny; sensitive = $sens; cron = $cronCount; risky_hist = $riskyHist
}
$stamp = Get-Date -Format 'yyyy-MM-dd_HHmmss'
$snapPath = Join-Path $SnapDir "$stamp.json"
$snap | ConvertTo-Json -Depth 6 | Set-Content -Path $snapPath -Encoding UTF8

# ---------- report ----------
$rep = New-Object System.Collections.ArrayList
[void]$rep.Add("SECURITY CHECKUP  $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
[void]$rep.Add(('=' * 70))
[void]$rep.Add('')
[void]$rep.Add("FINDINGS (HIGH=$(@($findings | Where-Object Sev -eq 'HIGH').Count) MED=$(@($findings | Where-Object Sev -eq 'MED').Count) LOW=$(@($findings | Where-Object Sev -eq 'LOW').Count))")
if ($findings.Count -eq 0) { [void]$rep.Add('  (none)') }
foreach ($f in ($findings | Sort-Object @{Expression={ switch ($_.Sev) { 'HIGH'{0} 'MED'{1} 'LOW'{2} default{3} } }})) {
    [void]$rep.Add("  [$($f.Sev)] $($f.Title)")
    [void]$rep.Add("         $($f.Evidence)")
}
[void]$rep.Add('')
[void]$rep.Add('LISTENING PORTS: ' + ($portKeys -join ', '))
[void]$rep.Add('SCHEDULED TASKS (non-MS): ' + (($tasks | ForEach-Object { "$($_.name)[$($_.state)]" }) -join ', '))
[void]$rep.Add('SSHD: ' + $sshdState + '  PasswordAuthentication=' + $sshdPw)
[void]$rep.Add('AV: ' + ($avNames -join ' ; '))
[void]$rep.Add("FIREWALL (third-party inbound on Any profile): $($fwAny.Count)")
foreach ($x in $fwAny) { [void]$rep.Add('  - ' + $x) }
[void]$rep.Add('NPM GLOBAL: ' + ($npm -join ', '))
[void]$rep.Add("EXTENSIONS: $($exts.Count)")
foreach ($e in $exts) { [void]$rep.Add('  - ' + $e) }
[void]$rep.Add('SENSITIVE DIRS:')
foreach ($s in $sens) { [void]$rep.Add('  - ' + $s) }
[void]$rep.Add('HERMES CRON: ' + $cronCount)
[void]$rep.Add('PS HISTORY risky cmds: ' + $riskyHist)
[void]$rep.Add('')
[void]$rep.Add('SNAPSHOT: ' + $snapPath)
$repPath = Join-Path $RepDir "$stamp.txt"
$rep -join "`r`n" | Set-Content -Path $repPath -Encoding UTF8

# ---------- console ----------
Write-Output ''
Write-Output "HIGH=$(@($findings | Where-Object Sev -eq 'HIGH').Count)  MED=$(@($findings | Where-Object Sev -eq 'MED').Count)  LOW=$(@($findings | Where-Object Sev -eq 'LOW').Count)"
foreach ($f in ($findings | Where-Object { $_.Sev -in 'HIGH','MED' })) {
    Write-Output "[$($f.Sev)] $($f.Title)"
    Write-Output "       $($f.Evidence)"
}
Write-Output ''
Show-Diff (Get-Snaps | Select-Object -Skip 1 -First 1) (Get-Snaps | Select-Object -First 1)
Write-Output "REPORT: $repPath"
