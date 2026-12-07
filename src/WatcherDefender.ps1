# Defender Operational event handling and detection correlation, split
# from Watcher.ps1. Dot-sourced by Watcher.ps1 at the position where this
# block originally appeared; requires script-scope variables set up by
# Watcher.ps1 ($Root, $config, $state, $alertLog, $defenderLog, $asrLog,
# $cfaLog, $networkProtectionLog, $defenderCursorPath).

function Get-DefenderLogPath {
    param([int]$EventId)
    switch ($EventId) {
        1121 { return $asrLog }
        1122 { return $asrLog }
        1129 { return $asrLog }
        1123 { return $cfaLog }
        1124 { return $cfaLog }
        1127 { return $cfaLog }
        1128 { return $cfaLog }
        1125 { return $networkProtectionLog }
        1126 { return $networkProtectionLog }
        default { return $defenderLog }
    }
}

$pendingDefenderDetections = @{}
$pendingDefenderStatePath = Join-Path $state "defender-pending.json"

function Get-NormalizedDefenderResources {
    param([string]$RawPath)
    if (-not $RawPath) { return @() }
    $resources = @()
    foreach ($part in ($RawPath -split ';\s*')) {
        $value = $part.Trim()
        $value = $value -replace '(?i)^(file|containerfile|regkey|runkey|service|taskscheduler|process):_', ''
        if ($value) { $resources += $value.ToLowerInvariant() }
    }
    return @($resources | Sort-Object -Unique)
}

function ConvertFrom-DefenderEvent {
    param($Event)
    try {
        [xml]$xml = $Event.ToXml()
        $data = @{}
        $nodes = $xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")
        foreach ($node in $nodes) {
            $name = [string]$node.GetAttribute("Name")
            if ($name) { $data[$name] = [string]$node.InnerText }
        }

        $rawPath = [string]$data["Path"]
        return [pscustomobject]@{
            EventId = [int]$Event.Id
            RecordId = [long]$Event.RecordId
            TimeCreated = $Event.TimeCreated
            DetectionId = ([string]$data["Detection ID"]).Trim().ToLowerInvariant()
            ThreatId = ([string]$data["Threat ID"]).Trim()
            ThreatName = ([string]$data["Threat Name"]).Trim()
            SeverityName = ([string]$data["Severity Name"]).Trim()
            Path = $rawPath
            Resources = @(Get-NormalizedDefenderResources $rawPath)
            ActionId = ([string]$data["Action ID"]).Trim()
            ActionName = ([string]$data["Action Name"]).Trim()
            ErrorCode = ([string]$data["Error Code"]).Trim()
            ErrorDescription = ([string]$data["Error Description"]).Trim()
            PostCleanStatus = ([string]$data["Post Clean Status"]).Trim()
            AdditionalActions = ([string]$data["Additional Actions String"]).Trim()
            RemediationUser = ([string]$data["Remediation User"]).Trim()
        }
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Parse Defender event XML" -Exception $_.Exception -Context @{EventId=$Event.Id;RecordId=$Event.RecordId}
        throw
    }
}

function Save-PendingDefenderDetections {
    try {
        $items = @($pendingDefenderDetections.Values | ForEach-Object {
            [ordered]@{
                RecordId=$_.RecordId
                DetectedAt=$_.DetectedAt.ToString("o")
                DetectionId=$_.DetectionId
                ThreatId=$_.ThreatId
                ThreatName=$_.ThreatName
                Path=$_.Path
                Resources=@($_.Resources)
                Alerted=[bool]$_.Alerted
            }
        })
        Write-SentinelAtomicJson $pendingDefenderStatePath @($items)
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Save pending Defender correlation state" -Exception $_.Exception -Severity "MEDIUM"
        throw
    }
}

function Load-PendingDefenderDetections {
    if (-not (Test-Path $pendingDefenderStatePath)) { return }
    try {
        $items = @(Get-Content $pendingDefenderStatePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop)
        foreach ($item in $items) {
            if (-not $item.RecordId) { continue }
            $pendingDefenderDetections[[string]$item.RecordId] = [pscustomobject]@{
                RecordId=[long]$item.RecordId
                DetectedAt=[datetime]$item.DetectedAt
                DetectionId=[string]$item.DetectionId
                ThreatId=[string]$item.ThreatId
                ThreatName=[string]$item.ThreatName
                Path=[string]$item.Path
                Resources=@($item.Resources)
                Alerted=[bool]$item.Alerted
            }
        }
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Load pending Defender correlation state" -Exception $_.Exception -Severity "MEDIUM"
    }
}

function Find-PendingDefenderDetection {
    param($Identity)
    $best = $null
    $bestScore = -1
    $windowSeconds = [int]$config.DefenderCorrelationWindowSeconds

    foreach ($candidate in @($pendingDefenderDetections.Values)) {
        $ageSeconds = ($Identity.TimeCreated - $candidate.DetectedAt).TotalSeconds
        if ($ageSeconds -lt -5 -or $ageSeconds -gt $windowSeconds) { continue }

        $score = 0
        if ($Identity.DetectionId -and $candidate.DetectionId) {
            if ($Identity.DetectionId -ne $candidate.DetectionId) { continue }
            $score += 10000
        } else {
            if ($Identity.ThreatId -and $candidate.ThreatId) {
                if ($Identity.ThreatId -ne $candidate.ThreatId) { continue }
                $score += 100
            }

            $intersection = @($Identity.Resources | Where-Object { $_ -in @($candidate.Resources) })
            if ($intersection.Count -gt 0) { $score += 50 + $intersection.Count }
            elseif (-not $Identity.ThreatId -or -not $candidate.ThreatId) { continue }

            if ($Identity.ThreatName -and $candidate.ThreatName -and $Identity.ThreatName -eq $candidate.ThreatName) {
                $score += 10
            }
        }

        # Prefer the closest earlier detection when identity scores tie.
        $score += [Math]::Max(0, 9 - [Math]::Floor([Math]::Abs($ageSeconds) / 30))
        if ($score -gt $bestScore) {
            $best = $candidate
            $bestScore = $score
        }
    }
    return $best
}

function Remove-PendingDefenderDetection {
    param($Pending)
    if ($Pending) {
        [void]$pendingDefenderDetections.Remove([string]$Pending.RecordId)
        Save-PendingDefenderDetections
    }
}

function Test-DefenderActionSuccess {
    param($Identity)
    return (-not $Identity.ErrorCode) -or $Identity.ErrorCode -in @("0","0x00000000")
}

function Get-DefenderActionClass {
    param($Identity)
    $actionName = [string]$Identity.ActionName
    $actionId = [string]$Identity.ActionId
    if ($actionName -match '^(?i)(Clean|Quarantine|Remove|Block)$' -or $actionId -in @("1","2","3","10")) { return "Neutralizing" }
    if ($actionName -match '^(?i)(Allow|NoAction|None)$' -or $actionId -in @("6","9","11")) { return "Permissive" }
    return "Unknown"
}

function Get-MatchingActiveThreats {
    param($Identity)
    try {
        $active = @(Get-MpThreat -ErrorAction Stop | Where-Object IsActive)
        if ($Identity.ThreatId) {
            return @($active | Where-Object { [string]$_.ThreatID -eq [string]$Identity.ThreatId })
        }
        if ($Identity.ThreatName) {
            return @($active | Where-Object { [string]$_.ThreatName -eq [string]$Identity.ThreatName })
        }
        return @()
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Read active Defender threats for event correlation" -Exception $_.Exception
        return @()
    }
}

function Handle-DefenderOutcome {
    param($Event,$Identity)

    $pending = Find-PendingDefenderDetection $Identity
    if (-not $pending) {
        [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
            Type="DefenderCorrelationMiss"
            Severity="MEDIUM"
            EventId=$Event.Id
            RecordId=$Event.RecordId
            DetectionId=$Identity.DetectionId
            ThreatId=$Identity.ThreatId
            ThreatName=$Identity.ThreatName
            Path=$Identity.Path
        }))
    }

    if ($Event.Id -in @(1118,1119)) {
        if ($pending) { Remove-PendingDefenderDetection $pending }

        $severity = if ($Event.Id -eq 1119) { "CRITICAL" } else { "HIGH" }
        [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
            Type="DefenderRemediationFailure"
            Severity=$severity
            EventId=$Event.Id
            RecordId=$Event.RecordId
            DetectionRecordId=if($pending){$pending.RecordId}else{$null}
            DetectionId=$Identity.DetectionId
            ThreatId=$Identity.ThreatId
            ThreatName=$Identity.ThreatName
            Path=$Identity.Path
            ActionId=$Identity.ActionId
            ActionName=$Identity.ActionName
            ErrorCode=$Identity.ErrorCode
            ErrorDescription=$Identity.ErrorDescription
            Reason=if($Event.Id -eq 1119){"Defender reported a critical remediation failure (1119)."}else{"Defender reported a remediation failure (1118)."}
        }))
        return
    }

    if ($Event.Id -ne 1117) { return }

    $actionClass = Get-DefenderActionClass $Identity
    $actionSucceeded = Test-DefenderActionSuccess $Identity

    if ($actionClass -eq "Unknown") {
        # Unknown/UserDefined actions are not assumed to be successful remediation.
        # Keep the pending detection so the unresolved timer can also surface it.
        [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
            Type="DefenderUnknownAction"
            Severity=if($pending){"HIGH"}else{"MEDIUM"}
            RecordId=$Event.RecordId
            DetectionRecordId=if($pending){$pending.RecordId}else{$null}
            DetectionId=$Identity.DetectionId
            ThreatId=$Identity.ThreatId
            ThreatName=$Identity.ThreatName
            Path=$Identity.Path
            ActionId=$Identity.ActionId
            ActionName=$Identity.ActionName
            ErrorCode=$Identity.ErrorCode
            ErrorDescription=$Identity.ErrorDescription
            Reason="1117 contained an action SentinelLocal cannot classify as neutralizing or permissive. Pending state is retained."
        }))
        return
    }

    if ($actionClass -eq "Permissive") {
        if ($pending) { Remove-PendingDefenderDetection $pending }

        [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
            Type="DefenderPermissiveAction"
            Severity="HIGH"
            RecordId=$Event.RecordId
            DetectionRecordId=if($pending){$pending.RecordId}else{$null}
            DetectionId=$Identity.DetectionId
            ThreatId=$Identity.ThreatId
            ThreatName=$Identity.ThreatName
            Path=$Identity.Path
            ActionId=$Identity.ActionId
            ActionName=$Identity.ActionName
            RemediationUser=$Identity.RemediationUser
            Reason="1117 recorded an Allow/NoAction/None-style outcome; do not treat this as successful neutralization."
        }))
        return
    }

    if (-not $actionSucceeded) {
        # Keep pending: 1118/1119 may follow, otherwise the unresolved timer alerts.
        [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
            Type="DefenderActionError"
            Severity="HIGH"
            RecordId=$Event.RecordId
            DetectionRecordId=if($pending){$pending.RecordId}else{$null}
            DetectionId=$Identity.DetectionId
            ThreatId=$Identity.ThreatId
            ThreatName=$Identity.ThreatName
            Path=$Identity.Path
            ActionId=$Identity.ActionId
            ActionName=$Identity.ActionName
            ErrorCode=$Identity.ErrorCode
            ErrorDescription=$Identity.ErrorDescription
            Reason="1117 reported an error. Pending state is retained for a possible 1118/1119 or timeout."
        }))
        return
    }

    # A successful, recognized neutralizing action resolves the pending item.
    if ($pending) { Remove-PendingDefenderDetection $pending }

    if ($actionClass -eq "Neutralizing" -and $config.AutoContainDefenderDetections) {
        Start-Sleep -Seconds ([int]$config.DefenderRemediationGraceSeconds)
        $matchingActiveThreats = @(Get-MatchingActiveThreats $Identity)
        if ($matchingActiveThreats.Count -gt 0) {
            try {
                Invoke-SentinelGlobalThreatRemoval -Config $config -Identity $Identity -Threats $matchingActiveThreats -AlertLog $alertLog
            } catch {
                Write-SentinelError -Root $Root -Component "Watcher" -Operation "Post-1117 active-threat escalation" -Exception $_.Exception
            }
        }
    }
}

function Handle-DefenderEvents {
    param([ref]$LastRecordId)
    try {
        $ids=1116,1117,1118,1119,1121,1122,1123,1124,1125,1126,1127,1128,1129,5007
        $batch=Get-SentinelEventBatch -LogName 'Microsoft-Windows-Windows Defender/Operational' -Cursor $LastRecordId.Value -CursorTime $script:defenderCursorTime -Ids $ids -BatchSize ([int]$config.EventBatchSize)
        if ($batch.Reset) {
            if (-not (Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{Type='EventLogCursorReset';Severity='HIGH';Log='Defender';PreviousCursor=$LastRecordId.Value;Reason='Cursor anchor disappeared or changed; log cleared or overwritten.'}))) { throw 'Cannot record event-log gap.' }
            $LastRecordId.Value=0L; $script:defenderCursorTime=''
            Write-SentinelAtomicJson $defenderCursorPath ([ordered]@{RecordId=0L;TimeCreated=''})
        }
        $events=@($batch.Events)

        foreach ($event in $events) {
            $identity = ConvertFrom-DefenderEvent $event
            $eventWritten=Write-SentinelJsonLine -Path (Get-DefenderLogPath $event.Id) -Data ([ordered]@{
                Type="DefenderEvent"
                EventId=$event.Id
                RecordId=$event.RecordId
                DetectionId=$identity.DetectionId
                ThreatId=$identity.ThreatId
                ThreatName=$identity.ThreatName
                Path=$identity.Path
                ActionId=$identity.ActionId
                ActionName=$identity.ActionName
                ErrorCode=$identity.ErrorCode
                Message=$event.Message
            })
            if (-not $eventWritten) { throw 'Cannot persist Defender event; cursor not advanced.' }

            if ($event.Id -eq 1116) {
                $pendingDefenderDetections[[string]$event.RecordId] = [pscustomobject]@{
                    RecordId=[long]$event.RecordId
                    DetectedAt=$event.TimeCreated
                    DetectionId=$identity.DetectionId
                    ThreatId=$identity.ThreatId
                    ThreatName=$identity.ThreatName
                    Path=$identity.Path
                    Resources=@($identity.Resources)
                    Alerted=$false
                }
                Save-PendingDefenderDetections
            }

            if ($event.Id -in @(1117,1118,1119)) {
                Handle-DefenderOutcome -Event $event -Identity $identity
            }

            if ($event.Id -eq 5007) {
                try {
                    & (Join-Path $Root "DefenderHealth.ps1") -Root $Root -Quiet
                } catch {
                    Write-SentinelError -Root $Root -Component "Watcher" -Operation "Health check after Defender configuration change" -Exception $_.Exception
                }
            }

            Write-SentinelAtomicJson $defenderCursorPath ([ordered]@{RecordId=[long]$event.RecordId;TimeCreated=$event.TimeCreated.ToString('o')})
            $LastRecordId.Value=[long]$event.RecordId
            $script:defenderCursorTime=$event.TimeCreated.ToString('o')
        }
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Read Defender Operational events" -Exception $_.Exception
    }
}

function Check-UnresolvedDefenderDetections {
    $now = Get-Date
    $stateChanged = $false

    foreach ($key in @($pendingDefenderDetections.Keys)) {
        $item = $pendingDefenderDetections[$key]
        $ageSeconds = ($now - $item.DetectedAt).TotalSeconds

        if (-not $item.Alerted -and $ageSeconds -ge [int]$config.UnresolvedDefenderDetectionAlertSeconds) {
            [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
                Type="DefenderRemediationPending"
                Severity="HIGH"
                DetectionRecordId=$item.RecordId
                DetectionId=$item.DetectionId
                ThreatId=$item.ThreatId
                ThreatName=$item.ThreatName
                Path=$item.Path
                DetectedAt=$item.DetectedAt.ToString("o")
                AgeSeconds=[math]::Round($ageSeconds,1)
                Reason="1116 has not yet been correlated with 1117, 1118, or 1119. No broad Remove-MpThreat action was taken."
            }))
            $item.Alerted=$true
            $stateChanged = $true
        }

        if ($ageSeconds -gt [int]$config.DefenderCorrelationWindowSeconds) {
            [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
                Type="DefenderPendingExpired"
                Severity="MEDIUM"
                DetectionRecordId=$item.RecordId
                DetectionId=$item.DetectionId
                ThreatId=$item.ThreatId
                ThreatName=$item.ThreatName
                Path=$item.Path
                DetectedAt=$item.DetectedAt.ToString("o")
                AgeSeconds=[math]::Round($ageSeconds,1)
                CorrelationWindowSeconds=[int]$config.DefenderCorrelationWindowSeconds
                Reason="The Defender correlation window expired. The pending record was archived to logs and removed from active pending state."
            }))
            [void]$pendingDefenderDetections.Remove([string]$key)
            $stateChanged = $true
        }
    }

    if ($stateChanged) {
        Save-PendingDefenderDetections
    }
}
