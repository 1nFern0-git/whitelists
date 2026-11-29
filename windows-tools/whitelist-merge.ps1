#requires -Version 5.1
<#
Объединение прогонов probe.ps1: оставляет значения, разрешённые во ВСЕХ прогонах.

  .\whitelist-merge.ps1
  .\whitelist-merge.ps1 --dry-run
  .\whitelist-merge.ps1 checks\run1 checks\run2
  .\whitelist-merge.ps1 -Checks D:\runs -Out D:\release

Результат: release\whitelist-common.txt и release\IP-whitelist-common.txt.
Логика и формат совпадают с tools/whitelist-merge/whitelist-merge.
#>
param(
    [string]$Checks = '',
    [string]$Out = '',
    [switch]$DryRun,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Dirs
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$ROOT = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$ALLOWED = @('allow', 'allow_tls', 'open_http')
$UTF8 = New-Object System.Text.UTF8Encoding($false)

function Write-Info { param([string]$Message) [Console]::Error.WriteLine("== $Message") }
function Fail { param([string]$Message) throw $Message }

function New-StringSet {
    return New-Object 'System.Collections.Generic.HashSet[string]'([StringComparer]::Ordinal)
}

function Get-IpValue {
    param([string]$IP)
    $p = $IP.Split('.')
    if ($p.Count -ne 4) { return [uint64]0 }
    return ([uint64]$p[0] * 16777216) + ([uint64]$p[1] * 65536) + ([uint64]$p[2] * 256) + [uint64]$p[3]
}

function Sort-Ips {
    param([string[]]$Items)
    return @($Items | Sort-Object -Property @{ Expression = { Get-IpValue $_ } })
}

function Read-TextLines {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return @() }
    return @([IO.File]::ReadAllLines($Path, [Text.Encoding]::UTF8) |
        ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
}

function Extract-Run {
    param([string]$Dir)
    $domains = New-StringSet
    $ips = New-StringSet
    $tsv = Join-Path $Dir 'result.tsv'
    if (Test-Path $tsv) {
        $lines = [IO.File]::ReadAllLines($tsv, [Text.Encoding]::UTF8)
        if ($lines.Count -gt 1) {
            $header = $lines[0] -split "`t"
            $iStatus = [Array]::IndexOf($header, 'status')
            $iKind = [Array]::IndexOf($header, 'kind')
            $iChecked = [Array]::IndexOf($header, 'checked_ip')
            $iAllowed = [Array]::IndexOf($header, 'allowed_ips')
            if ($iStatus -lt 0) { $iStatus = 2 }
            if ($iKind -lt 0) { $iKind = 1 }
            if ($iChecked -lt 0) { $iChecked = 3 }
            foreach ($line in $lines[1..($lines.Count - 1)]) {
                if (-not $line) { continue }
                $f = $line -split "`t"
                if ($f.Count -le $iStatus) { continue }
                $status = $f[$iStatus]
                if ($ALLOWED -notcontains $status) { continue }
                if ($f.Count -gt $iKind -and $f[$iKind] -eq 'domain') { [void]$domains.Add($f[0]) }
                $allowedRaw = ''
                if ($iAllowed -ge 0 -and $f.Count -gt $iAllowed) { $allowedRaw = $f[$iAllowed] }
                if ($allowedRaw) {
                    foreach ($ip in ($allowedRaw -split '\s+')) { if ($ip) { [void]$ips.Add($ip) } }
                } elseif ($status -in @('allow', 'allow_tls') -and $f.Count -gt $iChecked -and $f[$iChecked]) {
                    [void]$ips.Add($f[$iChecked])
                }
            }
        }
    } else {
        foreach ($value in (Read-TextLines (Join-Path $Dir 'allow-domains.txt'))) { [void]$domains.Add($value) }
        foreach ($value in (Read-TextLines (Join-Path $Dir 'allow-ips.txt'))) { [void]$ips.Add($value) }
    }
    return [pscustomobject]@{ Domains = $domains; Ips = $ips }
}

function Intersect {
    param([System.Collections.Generic.HashSet[string][]]$Sets)
    $counts = New-Object 'System.Collections.Generic.Dictionary[string,int]'([StringComparer]::Ordinal)
    foreach ($set in $Sets) {
        foreach ($value in $set) {
            if ($counts.ContainsKey($value)) { $counts[$value]++ } else { $counts[$value] = 1 }
        }
    }
    $n = $Sets.Count
    $result = @()
    foreach ($key in $counts.Keys) { if ($counts[$key] -eq $n) { $result += $key } }
    return $result
}

function Write-Lines {
    param([string]$Path, [string[]]$Lines)
    $parent = Split-Path $Path -Parent
    if ($parent -and -not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    $text = if ($Lines.Count -gt 0) { ($Lines -join "`n") + "`n" } else { '' }
    [IO.File]::WriteAllText($Path, $text, $UTF8)
}

try {
    if (-not $Checks) { $Checks = [string]$env:WLP_CHECKS }
    if (-not $Checks) { $Checks = if (Test-Path (Join-Path $ROOT 'checks')) { Join-Path $ROOT 'checks' } else { Join-Path (Get-Location) 'checks' } }
    if (-not $Out) { $Out = [string]$env:WLP_RELEASE }
    if (-not $Out) { $Out = if (Test-Path (Join-Path $ROOT 'src')) { Join-Path $ROOT 'release' } else { Join-Path (Get-Location) 'release' } }

    $runDirs = @()
    if ($Dirs -and $Dirs.Count -gt 0) {
        $runDirs = @($Dirs)
    } else {
        if (-not (Test-Path $Checks)) { Fail "каталог прогонов не найден: $Checks" }
        $runDirs = @(Get-ChildItem -LiteralPath $Checks -Directory | Sort-Object Name | ForEach-Object { $_.FullName })
    }

    $runs = @()
    foreach ($dir in $runDirs) {
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) { Write-Info "пропуск ${dir}: нет каталога"; continue }
        if (Test-Path (Join-Path $dir 'partial.txt')) { Write-Info "пропуск ${dir}: прогон прерван"; continue }
        if ((Test-Path (Join-Path $dir 'result.tsv')) -or
            (Test-Path (Join-Path $dir 'allow-domains.txt')) -or
            (Test-Path (Join-Path $dir 'allow-ips.txt'))) {
            $runs += $dir
        } else {
            Write-Info "пропуск ${dir}: нет result.tsv / allow-domains.txt / allow-ips.txt"
        }
    }
    if ($runs.Count -eq 0) { Fail "в $Checks нет прогонов" }
    if ($runs.Count -eq 1) { Write-Info 'внимание: один прогон, пересечение совпадает с ним' }

    $domainSets = @()
    $ipSets = @()
    foreach ($dir in $runs) {
        $extracted = Extract-Run $dir
        $domainSets += $extracted.Domains
        $ipSets += $extracted.Ips
        Write-Info ("прогон {0}: доменов {1}, IP {2}" -f (Split-Path $dir -Leaf), $extracted.Domains.Count, $extracted.Ips.Count)
    }

    $domains = @(Intersect -Sets $domainSets)
    $domains = @($domains | Sort-Object -CaseSensitive)
    $ips = @(Intersect -Sets $ipSets)
    $ips = @(Sort-Ips $ips)
    Write-Info "во всех $($runs.Count) прогонах: доменов $($domains.Count), IP $($ips.Count)"

    if ($DryRun) {
        Write-Output '--- домены (первые 10) ---'
        $domains | Select-Object -First 10
        Write-Output '--- IP (первые 5) ---'
        $ips | Select-Object -First 5
        Write-Info 'dry-run: файлы не записаны'
        exit 0
    }

    Write-Lines (Join-Path $Out 'whitelist-common.txt') $domains
    Write-Lines (Join-Path $Out 'IP-whitelist-common.txt') $ips
    Write-Info "домены: $(Join-Path $Out 'whitelist-common.txt') ($($domains.Count))"
    Write-Info "IP:     $(Join-Path $Out 'IP-whitelist-common.txt') ($($ips.Count))"
} catch {
    [Console]::Error.WriteLine("ошибка: $($_.Exception.Message)")
    exit 1
}
