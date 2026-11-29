#requires -Version 5.1
<#
Модем не должен быть маршрутом по умолчанию на хосте.
Проверки probe.ps1 привязаны к IP modem-интерфейса и от этого не зависят,
а браузер, обновления и фоновый трафик — зависят.

  .\net-guard.ps1 status
  .\net-guard.ps1 fix [-InterfaceIndex N] [-Force]
  .\net-guard.ps1 revert

Изменения активные (ActiveStore), не постоянная конфигурация адаптера: после
переподключения/modern standby маршрут может вернуться. Для постоянного
эффекта отключите «Использовать шлюз по умолчанию» в TCP/IPv4 → Дополнительно.
#>
param(
    [ValidateSet('status', 'fix', 'revert')]
    [string]$Command = 'status',
    [int]$InterfaceIndex = 0,
    [string]$InterfaceAlias = '',
    [switch]$Force
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$STATE_DIR = Join-Path $env:LOCALAPPDATA 'whitelist-tools'
$STATE_FILE = Join-Path $STATE_DIR 'net-guard-state.json'
$USB_RE = '(?i)USB\\|RNDIS|CDC|QMI|WWAN|HUAWEI|ANDROID|TEETHER|MTP|NCM|MDM|MODEM'

function Write-Info { param([string]$Message) [Console]::Error.WriteLine("== $Message") }
function Fail { param([string]$Message) throw $Message }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-Adapter {
    if ($InterfaceIndex -gt 0) {
        $na = Get-NetAdapter -InterfaceIndex $InterfaceIndex -ErrorAction SilentlyContinue
        if ($null -eq $na) { Fail "интерфейса $InterfaceIndex нет" }
        return $na
    }
    if ($InterfaceAlias -ne '') {
        $na = Get-NetAdapter -Name $InterfaceAlias -ErrorAction SilentlyContinue
        if ($null -eq $na) { Fail "интерфейса '$InterfaceAlias' нет" }
        return $na
    }
    $candidates = @()
    foreach ($nic in (Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.NetEnabled -and $_.InterfaceIndex -gt 0 })) {
        if ($nic.PNPDeviceID -match $USB_RE) {
            $na = Get-NetAdapter -InterfaceIndex $nic.InterfaceIndex -ErrorAction SilentlyContinue
            if ($na -and $na.InterfaceType -ne 'Wireless') { $candidates += $na }
        }
    }
    if ($candidates.Count -eq 0) { Fail "USB-модем не найден. Укажите -InterfaceIndex или -InterfaceAlias." }
    if ($candidates.Count -gt 1) { Write-Info 'несколько USB-интерфейсов — беру первый' }
    return $candidates[0]
}

function Test-ProbeRunning {
    $procs = @(Get-CimInstance Win32_Process -Filter "Name LIKE '%python%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match 'probe\.py' })
    return $procs.Count -gt 0
}

function Get-DefaultRoutes {
    param([int]$Index)
    return @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceIndex -eq $Index -and $_.NextHop -notin @('0.0.0.0', '::') })
}

function Invoke-Status {
    $ad = Resolve-Adapter
    Write-Output 'маршруты по умолчанию:'
    Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object { $_.RouteMetric + $_.InterfaceMetric } |
        ForEach-Object {
            $na = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
            Write-Output ("  {0,-18} via {1,-15} метрика {2,-3} [{3}]" -f $na.Name, $_.NextHop, ($_.RouteMetric + $_.InterfaceMetric), $na.Status)
        }
    $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object {
            $_.NextHop -notin @('0.0.0.0', '::') -and
            (Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue).Status -eq 'Up'
        } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric })
    if ($routes.Count -gt 0 -and $routes[0].InterfaceIndex -eq $ad.ifIndex) {
        Write-Output "проблема: трафик хоста идёт через модем $($ad.Name)"
        Write-Output "исправить: .\net-guard.ps1 fix -InterfaceIndex $($ad.ifIndex)"
        exit 1
    }
    Write-Output "ок: модем $($ad.Name) не является приоритетным маршрутом по умолчанию"
}

function Invoke-Fix {
    if (-not (Test-Admin)) { Fail 'нужны права администратора' }
    if (-not $Force -and (Test-ProbeRunning)) {
        Fail 'идёт проверка (python ... probe.py) — переподключение модема испортит результат. Дождитесь или используйте -Force'
    }
    $ad = Resolve-Adapter
    $iface = Get-NetIPInterface -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction Stop
    $dns = Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $routes = @(Get-DefaultRoutes -Index $ad.ifIndex)
    $other = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object {
            $_.InterfaceIndex -ne $ad.ifIndex -and $_.NextHop -notin @('0.0.0.0', '::') -and
            (Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue).Status -eq 'Up'
        })
    if ($other.Count -eq 0 -and -not $Force) {
        Fail 'другого маршрута по умолчанию нет — после fix хост останется без интернета. Подключите Wi-Fi или используйте -Force'
    }

    $state = [ordered]@{
        InterfaceIndex = $ad.ifIndex
        Alias          = $ad.Name
        InterfaceMetric = $iface.InterfaceMetric
        DnsServers     = @($dns.ServerAddresses)
        RemovedRoutes  = @($routes | ForEach-Object { [ordered]@{ NextHop = $_.NextHop; RouteMetric = $_.RouteMetric } })
    }
    if (-not (Test-Path $STATE_DIR)) { New-Item -ItemType Directory -Path $STATE_DIR -Force | Out-Null }

    Write-Info "правлю интерфейс $($ad.Name)"
    foreach ($route in $routes) {
        Remove-NetRoute -InputObject $route -Confirm:$false -ErrorAction SilentlyContinue
    }
    Set-NetIPInterface -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -InterfaceMetric 1000 -ErrorAction Stop
    try {
        Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ServerAddresses @() -ErrorAction Stop
    } catch {
        Write-Info "не удалось очистить DNS на интерфейсе; DNS всё равно опрашивается напрямую"
    }

    [IO.File]::WriteAllText($STATE_FILE, ($state | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
    Write-Info "готово: модем доступен по своей подсети, но не маршрут по умолчанию"
    Invoke-Status
}

function Invoke-Revert {
    if (-not (Test-Admin)) { Fail 'нужны права администратора' }
    if (-not (Test-Path $STATE_FILE)) { Fail "сохранённого состояния нет: $STATE_FILE" }
    $state = Get-Content $STATE_FILE -Raw -Encoding UTF8 | ConvertFrom-Json
    $index = [int]$state.InterfaceIndex
    $ad = Get-NetAdapter -InterfaceIndex $index -ErrorAction SilentlyContinue
    if (-not $ad) { Fail "интерфейс $index ($($state.Alias)) больше не существует" }

    Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -InterfaceMetric ([int]$state.InterfaceMetric) -ErrorAction Stop
    $servers = @($state.DnsServers | Where-Object { $_ -and $_ -ne '0.0.0.0' })
    if ($servers.Count -gt 0) {
        Set-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4 -ServerAddresses $servers -ErrorAction SilentlyContinue
    } else {
        Set-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4 -ResetServerAddresses -ErrorAction SilentlyContinue
    }
    foreach ($route in @($state.RemovedRoutes)) {
        if (-not $route.NextHop) { continue }
        New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $index `
            -NextHop $route.NextHop -RouteMetric ([int]$route.RouteMetric) `
            -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null
    }
    Remove-Item $STATE_FILE -Force -ErrorAction SilentlyContinue
    Write-Info "состояние $($state.Alias) восстановлено"
}

try {
    switch ($Command) {
        'status' { Invoke-Status }
        'fix'    { Invoke-Fix }
        'revert' { Invoke-Revert }
    }
} catch {
    [Console]::Error.WriteLine("ошибка: $($_.Exception.Message)")
    exit 1
}
