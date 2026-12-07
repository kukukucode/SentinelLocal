# Persistence scoring and comparison, split from Watcher.ps1.
# Dot-sourced by Watcher.ps1 at the position where these functions were
# originally defined; requires script-scope variables set up by Watcher.ps1
# ($Root, $config, $alertLog).

function Get-PersistenceScore {
    param($Item)
    $score=0
    $reasons=New-Object System.Collections.Generic.List[string]
    $value=[string]$Item.Value
    $key=[string]$Item.Key

    if ($value -match '(?i)EnergyDevice64|\\ProgramData\\InProcSvr32\\') {
        $score+=95; $reasons.Add("Known EnergyDevice64/InProcSvr32 persistence")
    }
    if ($value -match '(?i)\\ProgramData\\Google\\(Chrome|Update)\\') {
        $score+=50; $reasons.Add("ProgramData\Google persistence")
        if (Test-RandomishSegment $value) { $score+=30; $reasons.Add("Random-looking ProgramData\Google directory") }
    }
    if ($Item.Type -eq "Startup" -and $key -match '(?i)\.(hta|bat|cmd|vbs|js|lnk)$') {
        $score+=45; $reasons.Add("Script or shortcut in Startup")
    }
    if ($Item.Type -eq "Service" -and $value -match '(?i)LocalSystem.*\\ProgramData\\') {
        $score+=40; $reasons.Add("LocalSystem service from ProgramData")
    }
    if ($value -match '(?i)\\AppData\\Local\\Temp\\|\\Windows\\Temp\\') {
        $score+=45; $reasons.Add("Persistence points into Temp")
    }
    return [pscustomobject]@{Score=$score;Reasons=@($reasons)}
}

function Compare-Persistence {
    param($Old,$New)
    $oldMap=@{}
    foreach ($item in $Old) { $oldMap["$($item.Type)|$($item.Key)"]=[string]$item.Value }

    foreach ($item in $New) {
        $identity="$($item.Type)|$($item.Key)"
        if ((-not $oldMap.ContainsKey($identity)) -or ($oldMap[$identity] -ne [string]$item.Value)) {
            if (-not (Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{Type='PersistenceChange';Severity='MEDIUM';Item=$item;PreviousValue=$oldMap[$identity]}))) { throw 'Cannot persist persistence change.' }
            $scoreResult=Get-PersistenceScore $item
            if ($scoreResult.Score -ge [int]$config.ScorePolicy.DefenderCustomScan) {
                if (-not (Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
                    Type="Persistence";Score=$scoreResult.Score;Reasons=$scoreResult.Reasons;Item=$item
                }))) { throw "Cannot persist suspicious persistence entry." }
                Write-AppEvent ("Suspicious persistence: {0}`n{1}`n{2}" -f $item.Type,$item.Key,($scoreResult.Reasons -join "; "))
                $candidates=if($item.Type -eq 'Startup') {@($item.Key)} else {@(Get-SentinelPersistenceTargets $item.Value)}
                foreach($candidate in $candidates) {
                    if(Test-Path -LiteralPath $candidate -PathType Leaf) {
                        if(-not (Test-SentinelException -Path $candidate -Config $config)) {Queue-SentinelResponse -FilePath $candidate -Score $scoreResult.Score -Reasons $scoreResult.Reasons -Source Persistence}
                    }
                }
                if(-not $candidates.Count) {[void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{Type='PersistenceTargetUnresolved';Severity='HIGH';Item=$item;Reason='No literal local target; manual investigation required.'}))}

            }
        }
    }
    $newIdentities=@{}
    foreach($item in $New) { $newIdentities["$($item.Type)|$($item.Key)"]=$true }
    foreach($item in $Old) {
        if(-not $newIdentities.ContainsKey("$($item.Type)|$($item.Key)")) {
            if(-not (Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{Type='PersistenceRemoved';Severity='MEDIUM';Item=$item}))) { throw 'Cannot persist removed persistence entry.' }
        }
    }
}
