# Watcher logging and heartbeat helpers, split from Watcher.ps1.
# Dot-sourced by Watcher.ps1 at the position where these functions were
# originally defined; requires script-scope variables set up by Watcher.ps1
# ($Root, $config, $eventLog, $alertLog, $heartbeatPath,
# $integrityHeartbeatPath, $processMonitorMode).

function Write-TextLog {
    param([string]$Message)
    try {
        Add-Content -LiteralPath $eventLog -Value ("{0:o}`t{1}" -f (Get-Date),$Message) -Encoding UTF8 -ErrorAction Stop
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Write event log file" -Exception $_.Exception -Context @{Message=$Message}
    }
}

function Write-AppEvent {
    param([string]$Message,[int]$EventId=1001,[string]$EntryType="Warning")
    try {
        Write-EventLog -LogName Application -Source "SentinelLocal" -EventId $EventId -EntryType $EntryType -Message $Message -ErrorAction Stop
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Write Application event" -Exception $_.Exception -Context @{EventId=$EventId} -Severity "MEDIUM"
    }
}

function Write-Heartbeat {
    param(
        [long]$LastDefenderRecordId,
        [datetime]$StartedAt,
        [string]$Status = "Running"
    )
    $watcherProcessId = [System.Diagnostics.Process]::GetCurrentProcess().Id
    $heartbeat = [ordered]@{
        Version = [string]$config.Version
        Status = $Status
        WatcherProcessId = $watcherProcessId
        StartedAt = $StartedAt.ToString("o")
        LastUpdated = (Get-Date).ToString("o")
        LastDefenderRecordId = $LastDefenderRecordId
        ProcessMonitorMode = $processMonitorMode
    }
    try {
        Write-SentinelAtomicJson $heartbeatPath $heartbeat
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Write heartbeat" -Exception $_.Exception
    }
}


function Check-IntegrityMonitorHeartbeat {
    if (-not $config.SelfDefense.Enabled) { return }

    if (-not (Test-Path -LiteralPath $integrityHeartbeatPath)) {
        [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
            Type="SentinelSelfDefense"
            Severity="HIGH"
            Component="IntegrityMonitor"
            Reason="Integrity Monitor heartbeat file is missing."
        }))
        return
    }

    try {
        $heartbeat = Get-Content $integrityHeartbeatPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $age = ((Get-Date) - ([datetimeoffset]::Parse([string]$heartbeat.LastUpdated)).LocalDateTime).TotalSeconds
        $processAlive = $false
        if ($heartbeat.IntegrityMonitorProcessId) {
            $processAlive = [bool](Get-Process -Id ([int]$heartbeat.IntegrityMonitorProcessId) -ErrorAction SilentlyContinue)
        }
        if ($age -gt [int]$config.SelfDefense.HeartbeatStaleSeconds -or -not $processAlive) {
            [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
                Type="SentinelSelfDefense"
                Severity="CRITICAL"
                Component="IntegrityMonitor"
                AgeSeconds=[math]::Round($age,1)
                ProcessAlive=$processAlive
                Reason="Watcher detected a stale or dead Integrity Monitor."
            }))
        }
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Check Integrity Monitor heartbeat" -Exception $_.Exception -Severity "HIGH"
    }
}
