[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("install", "uninstall", "status", "logs", "restart", "config", "fast-ping", "help")]
    [string]$Command = "help",
    [string]$PattNDir,
    [switch]$FastPing,
    [switch]$Purge,
    [int]$Tail = 50,
    [switch]$Follow
)

$ErrorActionPreference = "Stop"
$TaskName = "PattN-SNI-Spoofing-Watcher"
$RepoDir = $PSScriptRoot
$InstallDir = "C:\ProgramData\SNI-Spoofing"

function Assert-Admin {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
    if (-not $isAdmin) {
        throw "Administrator privileges are required for '$Command'. Please re-run PowerShell as Administrator."
    }
}

function Find-BasePython {
    $candidates = @(
        @{ Exe = "py"; Args = @("-3") },
        @{ Exe = "python"; Args = @() },
        @{ Exe = "python3"; Args = @() }
    )
    $probe = "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}|{sys.base_prefix}')"
    foreach ($c in $candidates) {
        $cmd = Get-Command $c.Exe -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        try {
            $out = & $cmd.Source @($c.Args + @("-c", $probe)) 2>$null
            if ($LASTEXITCODE -ne 0 -or -not $out) { continue }
            $parts = ($out | Select-Object -Last 1).ToString().Trim().Split("|", 2)
            if ($parts.Count -ne 2) { continue }
            $ver = [version]$parts[0]
            if ($ver -lt [version]"3.10") { continue }
            $prefix = $parts[1]
            $pyExe = Join-Path $prefix "python.exe"
            $pywExe = Join-Path $prefix "pythonw.exe"
            if ((Test-Path -LiteralPath $pyExe) -and (Test-Path -LiteralPath $pywExe)) {
                return @{
                    Version = $parts[0]
                    Prefix  = $prefix
                    Python  = $pyExe
                    PythonW = $pywExe
                }
            }
        } catch {
            continue
        }
    }
    throw "Python 3.10+ (with python.exe and pythonw.exe) was not found. Install Python 3.10+ from python.org and retry."
}

function Test-IsClientDir([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Container)) {
        return $false
    }
    return (Test-Path -LiteralPath (Join-Path $Path "PattN.exe")) -or
           (Test-Path -LiteralPath (Join-Path $Path "v2rayN.exe")) -or
           (Test-Path -LiteralPath (Join-Path $Path "binConfigs"))
}

function Find-PattNDir([string]$ExplicitDir) {
    if (-not [string]::IsNullOrWhiteSpace($ExplicitDir)) {
        $resolved = (Resolve-Path -LiteralPath $ExplicitDir -ErrorAction Stop).Path
        if (-not (Test-IsClientDir $resolved)) {
            throw "Provided -PattNDir does not look like a PattN/v2rayN folder (missing PattN.exe, v2rayN.exe, or binConfigs): $resolved"
        }
        return $resolved
    }

    if ($RepoDir -match '[\\/]bin[\\/]sni-spoofing$') {
        $grandparent = Split-Path -Parent (Split-Path -Parent $RepoDir)
        if (Test-IsClientDir $grandparent) {
            return $grandparent
        }
    }

    $running = Get-Process -Name "PattN*", "v2rayN*" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($running -and $running.Path) {
        $procDir = Split-Path -Parent $running.Path
        if (Test-IsClientDir $procDir) {
            return $procDir
        }
    }

    $probePatterns = @(
        "C:\Program Files\PattN-windows-64",
        "C:\Program Files\v2rayN-windows-64",
        "C:\Program Files\PattN*",
        "C:\Program Files\v2rayN*",
        (Join-Path $env:LOCALAPPDATA "PattN*"),
        (Join-Path $env:LOCALAPPDATA "v2rayN*"),
        (Join-Path $env:USERPROFILE "Desktop\PattN*")
    )
    foreach ($pattern in $probePatterns) {
        $matches = Get-Item -Path $pattern -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer }
        foreach ($m in $matches) {
            if (Test-IsClientDir $m.FullName) {
                return $m.FullName
            }
        }
    }

    throw "Could not auto-detect your PattN/v2rayN directory. Re-run with -PattNDir `"C:\path\to\v2rayN-windows-64`"."
}

function Get-DetectedClients([string]$ExplicitDir) {
    $candidateDirs = @()
    if (-not [string]::IsNullOrWhiteSpace($ExplicitDir)) {
        $candidateDirs += (Resolve-Path -LiteralPath $ExplicitDir -ErrorAction Stop).Path
    }
    $candidateDirs += @("C:\Program Files\PattN-windows-64", "C:\Program Files\v2rayN-windows-64")
    if ($RepoDir -match '[\\/]bin[\\/]sni-spoofing$') {
        $candidateDirs += (Split-Path -Parent (Split-Path -Parent $RepoDir))
    }

    $clients = @()
    foreach ($cDir in ($candidateDirs | Select-Object -Unique)) {
        if ([string]::IsNullOrWhiteSpace($cDir) -or -not (Test-Path -LiteralPath $cDir -PathType Container)) { continue }
        foreach ($exe in @("PattN.exe", "v2rayN.exe")) {
            if (Test-Path -LiteralPath (Join-Path $cDir $exe)) {
                $clients += [PSCustomObject]@{ Exe = $exe; Dir = $cDir }
            }
        }
    }
    return $clients
}

function Stop-SniProcesses {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task -and $task.State -eq "Running") {
        Stop-ScheduledTask -TaskName $TaskName
    }
    Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe' OR Name = 'python.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match '(?:ProgramData\\SNI-Spoofing|bin\\sni-spoofing)\\' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

function Invoke-FastPing([string]$ResolvedClientDir) {
    Assert-Admin
    $running = Get-Process -Name "PattN*", "v2rayN*" -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and ([System.IO.Path]::GetDirectoryName($_.Path) -ieq $ResolvedClientDir) }
    if ($running) {
        throw "Client in '$ResolvedClientDir' is currently running. Close it completely before running 'fast-ping' so it does not overwrite guiNConfig.json on exit."
    }
    $cfgPath = Join-Path $ResolvedClientDir "guiConfigs\guiNConfig.json"
    if (-not (Test-Path -LiteralPath $cfgPath)) {
        throw "Missing client config at $cfgPath"
    }
    $bakPath = "$cfgPath.bak"
    if (-not (Test-Path -LiteralPath $bakPath)) {
        Copy-Item -LiteralPath $cfgPath -Destination $bakPath -Force
        Write-Output "Created backup: $bakPath"
    }

    $raw = [System.IO.File]::ReadAllText($cfgPath, [System.Text.UTF8Encoding]::new($false))
    $updated = $raw
    if ($updated -match '"SpeedTestPageSize"\s*:') {
        $updated = [regex]::Replace($updated, '("SpeedTestPageSize"\s*:\s*)(?:null|\d+)', '${1}200')
    }
    if ($updated -match '"SpeedTestDelayInterval"\s*:') {
        $updated = [regex]::Replace($updated, '("SpeedTestDelayInterval"\s*:\s*)(?:null|\d+)', '${1}0')
    }

    $parsed = $updated | ConvertFrom-Json
    if ($parsed.SpeedTestItem.SpeedTestPageSize -ne 200 -or $parsed.SpeedTestItem.SpeedTestDelayInterval -ne 0) {
        $parsed.SpeedTestItem | Add-Member -NotePropertyName "SpeedTestPageSize" -NotePropertyValue 200 -Force
        $parsed.SpeedTestItem | Add-Member -NotePropertyName "SpeedTestDelayInterval" -NotePropertyValue 0 -Force
        $updated = $parsed | ConvertTo-Json -Depth 20
    }

    [System.IO.File]::WriteAllText($cfgPath, $updated, [System.Text.UTF8Encoding]::new($false))
    Write-Output "Updated $cfgPath (SpeedTestPageSize=200, SpeedTestDelayInterval=0)."
}

function Invoke-Install {
    Assert-Admin
    $py = Find-BasePython
    $targetDir = $InstallDir
    $clients = Get-DetectedClients $PattNDir
    if ($clients.Count -eq 0) {
        $fallbackDir = Find-PattNDir $PattNDir
        $exeGuess = if (Test-Path -LiteralPath (Join-Path $fallbackDir "v2rayN.exe")) { "v2rayN.exe" } else { "PattN.exe" }
        $clients = @([PSCustomObject]@{ Exe = $exeGuess; Dir = $fallbackDir })
    }

    Write-Output "Python $($py.Version)     : $($py.Python)"
    Write-Output "Install target  : $targetDir"
    foreach ($c in $clients) {
        Write-Output "Monitored client: $($c.Exe) -> $($c.Dir)"
    }

    Stop-SniProcesses
    New-Item -ItemType Directory -Force -Path (Join-Path $targetDir "sni_spoof\utils") | Out-Null

    $srcFull = [System.IO.Path]::GetFullPath($RepoDir).TrimEnd('\')
    $dstFull = [System.IO.Path]::GetFullPath($targetDir).TrimEnd('\')
    if ($srcFull -ine $dstFull) {
        Copy-Item -LiteralPath (Join-Path $RepoDir "sni_spoof") -Destination $targetDir -Recurse -Force
        foreach ($file in @("watcher.py", "manage.ps1", "install.ps1", "uninstall.ps1", "test_selfcheck.py", "requirements.txt", "config.example.json")) {
            $srcFile = Join-Path $RepoDir $file
            if (Test-Path -LiteralPath $srcFile) {
                Copy-Item -LiteralPath $srcFile -Destination (Join-Path $targetDir $file) -Force
            }
        }
    }

    $targetCfg = Join-Path $targetDir "config.json"
    if (-not (Test-Path -LiteralPath $targetCfg)) {
        Copy-Item -LiteralPath (Join-Path $targetDir "config.example.json") -Destination $targetCfg -Force
        Write-Output "Created default config: $targetCfg"
    } else {
        Write-Output "Preserved existing config: $targetCfg"
    }

    $targetLog = Join-Path $targetDir "sni-spoofing.log"
    if (-not (Test-Path -LiteralPath $targetLog)) {
        New-Item -ItemType File -Path $targetLog -Force | Out-Null
    }

    $userId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls $targetCfg /grant "${userId}:(M)" | Out-Null
    & icacls $targetLog /grant "${userId}:(M)" | Out-Null

    $venvDir = Join-Path $targetDir "venv"
    $venvSite = Join-Path $venvDir "Lib\site-packages"
    if (-not (Test-Path -LiteralPath (Join-Path $venvDir "Scripts\python.exe"))) {
        Write-Output "Creating virtual environment..."
        & $py.Python -m venv $venvDir
        if ($LASTEXITCODE -ne 0) { throw "Failed to create venv at $venvDir" }
    }

    $hasPydivert = $false
    try {
        & $py.Python -c "import sys; sys.path.insert(0, r'$venvSite'); import pydivert" 2>$null
        if ($LASTEXITCODE -eq 0) { $hasPydivert = $true }
    } catch { }

    if (-not $hasPydivert) {
        Write-Output "Installing dependencies from requirements.txt..."
        & (Join-Path $venvDir "Scripts\pip.exe") install -r (Join-Path $targetDir "requirements.txt")
        if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
    }

    # Create per-file symlinks in each client's bin\sni-spoofing so config/log/manager are easy to find
    # and survive client app updates without putting the runtime/venv inside app folders.
    foreach ($cDir in ($clients | Select-Object -ExpandProperty Dir -Unique)) {
        $stubDir = Join-Path $cDir "bin\sni-spoofing"
        New-Item -ItemType Directory -Force -Path $stubDir | Out-Null
        foreach ($linkName in @("config.json", "sni-spoofing.log", "manage.ps1")) {
            $linkPath = Join-Path $stubDir $linkName
            $linkTarget = Join-Path $targetDir $linkName
            if (Test-Path -LiteralPath $linkPath) {
                Remove-Item -LiteralPath $linkPath -Force
            }
            New-Item -ItemType SymbolicLink -Path $linkPath -Target $linkTarget -Force | Out-Null
        }
        Write-Output "Linked visible files in: $stubDir"
    }

    $watcherPath = Join-Path $targetDir "watcher.py"
    $clientSpecs = @()
    foreach ($c in $clients) {
        $clientSpecs += "--client `"$($c.Exe)=$($c.Dir)`""
    }
    $actionArgs = "`"$watcherPath`" " + ($clientSpecs -join " ")
    $action = New-ScheduledTaskAction -Execute $py.PythonW -Argument $actionArgs -WorkingDirectory $targetDir
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $userId
    $principal = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -MultipleInstances IgnoreNew

    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings `
        -Description "On-demand headless SNI-Spoofing watcher for PattN and v2rayN" `
        -Force | Out-Null

    Start-ScheduledTask -TaskName $TaskName
    Write-Output "Installed and started Scheduled Task '$TaskName'."

    if ($FastPing) {
        foreach ($cDir in ($clients | Select-Object -ExpandProperty Dir -Unique)) {
            Invoke-FastPing $cDir
        }
    }
}

function Invoke-Uninstall {
    Assert-Admin
    Stop-SniProcesses
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Output "Removed Scheduled Task '$TaskName'."
    } else {
        Write-Output "Scheduled Task '$TaskName' was not registered."
    }

    if ($Purge) {
        $targetDir = $InstallDir
        $srcFull = [System.IO.Path]::GetFullPath($RepoDir).TrimEnd('\')
        $dstFull = [System.IO.Path]::GetFullPath($targetDir).TrimEnd('\')
        if ($srcFull.StartsWith($dstFull, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Warning "Cannot -Purge '$targetDir' while running from inside it. Run uninstall -Purge from another directory or delete '$targetDir' manually."
        } elseif (Test-Path -LiteralPath $targetDir) {
            Remove-Item -LiteralPath $targetDir -Recurse -Force
            Write-Output "Purged directory: $targetDir"
        }
    }
}

function Invoke-Status {
    $targetDir = $InstallDir
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Write-Output "=== Scheduled Task ==="
    if ($task) {
        Write-Output "  Name  : $($task.TaskName)"
        Write-Output "  State : $($task.State)"
    } else {
        Write-Output "  Not installed"
    }

    Write-Output "`n=== Processes ==="
    $procs = Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe' OR Name = 'python.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match '(?:ProgramData\\SNI-Spoofing|bin\\sni-spoofing)\\' }
    if ($procs) {
        foreach ($pr in $procs) {
            $gp = Get-Process -Id $pr.ProcessId -ErrorAction SilentlyContinue
            $memMb = if ($gp) { [math]::Round($gp.WorkingSet64 / 1MB, 1) } else { 0 }
            $cpuSec = if ($gp) { [math]::Round($gp.TotalProcessorTime.TotalSeconds, 2) } else { 0 }
            $role = if ($pr.CommandLine -match 'watcher\.py') { "watcher" } else { "engine" }
            Write-Output "  [$role] $($pr.Name) PID=$($pr.ProcessId) RAM=${memMb}MB CPU=${cpuSec}s"
        }
    } else {
        Write-Output "  None running"
    }

    $cfgPath = Join-Path $targetDir "config.json"
    $listenPort = 40443
    Write-Output "`n=== Config ($cfgPath) ==="
    if (Test-Path -LiteralPath $cfgPath) {
        $cfg = Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json
        $listenPort = [int]$cfg.LISTEN_PORT
        Write-Output "  LISTEN : $($cfg.LISTEN_HOST):$($cfg.LISTEN_PORT)"
        Write-Output "  TARGET : $($cfg.CONNECT_IP):$($cfg.CONNECT_PORT)"
        Write-Output "  SNI    : $($cfg.FAKE_SNI)"
    } else {
        Write-Output "  Missing config.json"
    }

    Write-Output "`n=== Port $listenPort Listener ==="
    $listeners = netstat -ano | Select-String ":$listenPort "
    if ($listeners) {
        $listeners | ForEach-Object { Write-Output "  $_" }
    } else {
        Write-Output "  Idle (not listening)"
    }
}

function Invoke-Logs {
    $logPath = Join-Path $InstallDir "sni-spoofing.log"
    if (-not (Test-Path -LiteralPath $logPath)) {
        Write-Output "No log file yet at $logPath"
        return
    }
    if ($Follow) {
        Get-Content -LiteralPath $logPath -Tail $Tail -Wait
    } else {
        Get-Content -LiteralPath $logPath -Tail $Tail
    }
}

function Show-Help {
@"
SNI-Spoofing Manager for PattN & v2rayN (C:\ProgramData\SNI-Spoofing)

Usage:
  .\manage.ps1 <command> [options]

Commands:
  install    Install/update headless watcher + venv and start Scheduled Task (Admin)
  uninstall  Stop watcher/engine and remove Scheduled Task (Admin)
  status     Show task state, watcher/engine processes, config, and port listener
  logs       Show recent sni-spoofing.log lines (-Tail N, -Follow)
  restart    Restart the Scheduled Task cleanly (Admin)
  config     Open config.json in Notepad (saving auto-reloads running engine)
  fast-ping  Set SpeedTestPageSize=200 & SpeedTestDelayInterval=0 (Admin, client closed)
  help       Show this help message

Options:
  -PattNDir <path>  Explicit path to PattN/v2rayN folder (auto-detected by default)
  -FastPing         Also apply fast-ping settings during 'install'
  -Purge            Also delete C:\ProgramData\SNI-Spoofing during 'uninstall'
  -Tail <N>         Number of log lines (default 50)
  -Follow           Stream log updates live
"@ | Write-Output
}

switch ($Command) {
    "install"   { Invoke-Install }
    "uninstall" { Invoke-Uninstall }
    "status"    { Invoke-Status }
    "logs"      { Invoke-Logs }
    "restart"   {
        Assert-Admin
        Stop-SniProcesses
        Start-ScheduledTask -TaskName $TaskName
        Start-Sleep -Seconds 1
        Invoke-Status
    }
    "config"    {
        $cfgPath = Join-Path $InstallDir "config.json"
        Write-Output "Opening $cfgPath (saving while active auto-reloads SNI-Spoofing)."
        Start-Process notepad.exe -ArgumentList "`"$cfgPath`""
    }
    "fast-ping" {
        $resolvedPattN = Find-PattNDir $PattNDir
        Invoke-FastPing $resolvedPattN
    }
    "help"      { Show-Help }
}
