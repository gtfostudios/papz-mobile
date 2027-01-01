<#
.SYNOPSIS
    Reboot-resilient Windows + WSL2 helper for a papz-mobile LAN Device Farm.

.DESCRIPTION
    Re-attaches USB mobile test devices (Android / Apple iOS / iPadOS) to WSL2 via `usbipd`,
    refreshes `netsh interface portproxy` forwarding into the current dynamic WSL2 IPv4 address,
    and ensures a scoped Windows Defender Firewall allow rule exists for the farm TLS port.

    Run from an elevated Windows PowerShell prompt (or register as a Windows Task Scheduler
    "At startup" / "At log on" task after WSL2 boots).

.PARAMETER FarmPort
    TCP port where `papz-mobile serve` listens inside WSL2 (default: 8469).

.PARAMETER Distro
    Optional WSL2 distribution name (defaults to the default WSL distro).

.PARAMETER AllowedSubnet
    Optional RemoteAddress firewall scope (e.g. "LocalSubnet" or "192.0.2.0/24").
    Defaults to "LocalSubnet" so the farm port is never exposed to public networks.

.PARAMETER BusIds
    Optional explicit `usbipd` bus IDs to attach (e.g. -BusIds "1-4","2-1").
    When omitted, auto-attaches bound Apple and Android USB devices matching -MatchPattern.

.PARAMETER MatchPattern
    Regex matched against `usbipd list` descriptions when -BusIds is omitted
    (default: "Apple Mobile Device|iPad|iPhone|Android|ADB|Pixel|Samsung").

.PARAMETER SkipUsb
    Skip `usbipd` USB attachment and only refresh WSL2 portproxy + firewall rules.

.PARAMETER DryRun
    Print the planned actions without modifying usbipd, portproxy, or firewall rules.

.EXAMPLE
    .\wsl2-usbipd-farm-rebind.ps1 -FarmPort 8469 -AllowedSubnet LocalSubnet

.EXAMPLE
    .\wsl2-usbipd-farm-rebind.ps1 -BusIds "1-4" -FarmPort 8469 -Distro Ubuntu
#>
[CmdletBinding()]
param(
    [ValidateRange(1024, 65535)]
    [int]$FarmPort = 8469,

    [string]$Distro = "",

    [string]$AllowedSubnet = "LocalSubnet",

    [string[]]$BusIds = @(),

    [string]$MatchPattern = "Apple Mobile Device|iPad|iPhone|Android|ADB|Pixel|Samsung",

    [switch]$SkipUsb,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Invoke-Step {
    param(
        [Parameter(Mandatory)] [string]$Description,
        [Parameter(Mandatory)] [scriptblock]$Action
    )
    if ($DryRun) {
        Write-Host "[DRY-RUN] $Description" -ForegroundColor Yellow
    } else {
        Write-Host "==> $Description" -ForegroundColor Cyan
        & $Action
    }
}

# 1. Resolve the live WSL2 eth0 IPv4 address (rotates across Windows/WSL2 reboots).
$wslArgs = @()
if (-not [string]::IsNullOrWhiteSpace($Distro)) {
    $wslArgs += @("-d", $Distro)
}
$wslArgs += @("--", "sh", "-lc", "ip -4 -o addr show dev eth0 | awk '{print `$4}' | cut -d/ -f1 | head -n1")

$wslIp = (& wsl.exe @wslArgs 2>$null | Select-Object -First 1)
if ([string]::IsNullOrWhiteSpace($wslIp)) {
    throw "Could not resolve WSL2 eth0 IPv4 address. Ensure WSL2 is started before running this script."
}
$wslIp = $wslIp.Trim()
Write-Host "Resolved WSL2 IPv4: $wslIp" -ForegroundColor Green

# 2. Re-attach matching USB mobile test devices into WSL2 via usbipd-win.
if (-not $SkipUsb) {
    $usbipdCmd = Get-Command usbipd.exe -ErrorAction SilentlyContinue
    if ($null -eq $usbipdCmd) {
        Write-Warning "usbipd.exe not found in PATH; install usbipd-win or pass -SkipUsb."
    } else {
        $targetBusIds = @($BusIds | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($targetBusIds.Count -eq 0) {
            $usbLines = & usbipd.exe list 2>$null
            foreach ($line in $usbLines) {
                if ($line -match '^\s*(\d+-\d+(?:\.\d+)?)\s+[0-9a-fA-F]{4}:[0-9a-fA-F]{4}\s+(.+?)\s{2,}(Shared|Not shared|Attached)\s*$') {
                    $busId = $Matches[1]
                    $desc = $Matches[2]
                    $state = $Matches[3]
                    if ($desc -match $MatchPattern) {
                        Write-Host "Matched USB device [$busId] ($state): $desc"
                        if ($state -ne "Attached") {
                            $targetBusIds += $busId
                        }
                    }
                }
            }
        }

        foreach ($busId in ($targetBusIds | Select-Object -Unique)) {
            Invoke-Step "Binding and attaching USB bus $busId into WSL2" {
                & usbipd.exe bind --busid $busId 2>$null | Out-Null
                $attachArgs = @("attach", "--wsl", "--busid", $busId)
                if (-not [string]::IsNullOrWhiteSpace($Distro)) {
                    $attachArgs += @("--distribution", $Distro)
                }
                & usbipd.exe @attachArgs
            }
        }

        if ($targetBusIds.Count -eq 0) {
            Write-Host "No detached matching USB devices needed usbipd re-attachment."
        }
    }
}

# 3. Refresh Windows portproxy forwarding into the live WSL2 IPv4 address.
Invoke-Step "Updating netsh portproxy 0.0.0.0:$FarmPort -> ${wslIp}:$FarmPort" {
    & netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=$FarmPort 2>$null | Out-Null
    & netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=$FarmPort connectaddress=$wslIp connectport=$FarmPort | Out-Null
}

# 4. Ensure a scoped Windows Defender Firewall rule permits LAN clients to reach the farm port.
$ruleName = "papz-mobile LAN Farm TCP $FarmPort"
Invoke-Step "Ensuring Windows Firewall rule '$ruleName' (RemoteAddress=$AllowedSubnet)" {
    $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        New-NetFirewallRule `
            -DisplayName $ruleName `
            -Direction Inbound `
            -Action Allow `
            -Protocol TCP `
            -LocalPort $FarmPort `
            -RemoteAddress $AllowedSubnet `
            -Profile Private | Out-Null
    } else {
        Set-NetFirewallRule `
            -DisplayName $ruleName `
            -Enabled True `
            -Action Allow `
            -Profile Private | Out-Null
        Set-NetFirewallAddressFilter `
            -InputObject (Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $existing) `
            -RemoteAddress $AllowedSubnet | Out-Null
    }
}

Write-Host ""
Write-Host "WSL2 LAN Device Farm rebind complete: TCP :$FarmPort -> ${wslIp}:$FarmPort (scope=$AllowedSubnet)" -ForegroundColor Green
