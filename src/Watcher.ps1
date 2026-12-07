param(
    [string]$Root = "C:\ProgramData\SentinelLocal",
    [switch]$AnalysisOnly
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "Common.ps1")
. (Join-Path $PSScriptRoot 'SysmonMonitoring.ps1')

$configPath = Join-Path $Root "Config.json"
try {
    $config = Get-Content $configPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
} catch {
    Write-SentinelError -Root $Root -Component "Watcher" -Operation "Load config" -Exception $_.Exception
    throw
}

Assert-SentinelConfig $config
Initialize-SentinelNative
$logs = Join-Path $Root "logs"
$state = Join-Path $Root "state"
$evidence = Join-Path $Root "evidence"
New-Item $logs,$state,$evidence -ItemType Directory -Force | Out-Null
$watcherCreated=$false
if($AnalysisOnly){$watcherMutex=Enter-SentinelLogLock (Join-Path $state 'sysmon-analysis.owner');$watcherCreated=$true}
else{$watcherMutex=[Threading.Mutex]::new($true,'Global\SentinelLocalWatcher',[ref]$watcherCreated)}
if(-not $watcherCreated) { throw 'A SentinelLocal Watcher already owns this host; duplicate monitoring refused.' }

$eventLog = Join-Path $logs "events.log"
$alertLog = Join-Path $logs "alerts.jsonl"
$defenderLog = Join-Path $logs "defender-events.jsonl"
$asrLog = Join-Path $logs "asr-events.jsonl"
$cfaLog = Join-Path $logs "cfa-events.jsonl"
$networkProtectionLog = Join-Path $logs "network-protection-events.jsonl"
$lastDefenderState = Join-Path $state "defender-last-record.txt"
$defenderCursorPath = Join-Path $state 'defender-cursor.json'
$defenderCursorTime = ''
$sysmonCursorPath = Join-Path $state 'sysmon-cursor.json'
$heartbeatPath = Join-Path $state "watcher-heartbeat.json"
$integrityHeartbeatPath = Join-Path $state "integrity-monitor-heartbeat.json"
$responseQueueRoot = Join-Path $state "response-queue"
$responseQueueHigh = Join-Path $responseQueueRoot "high"
$responseQueueNormal = Join-Path $responseQueueRoot "normal"
$responseQueueProcessing = Join-Path $responseQueueRoot "processing"
$responseQueueFailed = Join-Path $responseQueueRoot "failed"
$responseDedupeStatePath = Join-Path $state $(if($AnalysisOnly){'response-path-dedupe-sysmon.json'}else{'response-path-dedupe.json'})
New-Item $responseQueueHigh,$responseQueueNormal,$responseQueueProcessing,$responseQueueFailed -ItemType Directory -Force | Out-Null

$responsePathDedupe = @{};$responseDedupeDisabled=$false
try {
    $saved=Invoke-SentinelNative @{op='journal_open';path=$responseDedupeStatePath;mode='path';now=[datetimeoffset]::Now.ToString('o');max_age=[Math]::Max([int]$config.ResponseQueueDedupeSeconds*4,3600)}
    foreach($entry in @($saved.Rows)){$responsePathDedupe[[string]$entry.Key]=[pscustomobject]@{LastQueued=[datetimeoffset]::Parse([string]$entry.LastQueued);Score=[int]$entry.Score}}
}catch{
    $responsePathDedupe=@{};$responseDedupeDisabled=$true
    Write-SentinelError -Root $Root -Component Watcher -Operation 'Load dedupe journal; persistent reuse disabled and existing evidence preserved' -Exception $_.Exception -Severity HIGH
}

function Save-ResponsePathDedupe {
    param([string]$ChangedKey)
    if($responseDedupeDisabled){Remove-SentinelExpiredMemoryDedupe $responsePathDedupe ([Math]::Max([int]$config.ResponseQueueDedupeSeconds*4,3600)) -PathMode;return}
    try{
        $row=$responsePathDedupe[$ChangedKey]
        $saved=Invoke-SentinelNative @{op='journal_put';path=$responseDedupeStatePath;key=$ChangedKey;at=$row.LastQueued.ToString('o');score=[int]$row.Score;now=[datetimeoffset]::Now.ToString('o');max_age=[Math]::Max([int]$config.ResponseQueueDedupeSeconds*4,3600)}
        foreach($key in @($saved.ExpiredKeys)){$responsePathDedupe.Remove([string]$key)}
    }catch{$script:responseDedupeDisabled=$true;Write-SentinelError -Root $Root -Component Watcher -Operation 'Append response dedupe journal; persistent reuse disabled until restart' -Exception $_.Exception -Severity HIGH}
}



. (Join-Path $PSScriptRoot 'WatcherLogging.ps1')

function Get-ProcessInfo {
    param([int]$ProcessIdValue)
    try {
        $process = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessIdValue" -ErrorAction Stop
        if (-not $process) { return $null }
        return [ordered]@{
            ProcessId=[int]$process.ProcessId
            ParentProcessId=[int]$process.ParentProcessId
            Name=$process.Name
            ExecutablePath=$process.ExecutablePath
            CommandLine=$process.CommandLine
            CreationDate=if($process.CreationDate){([datetime]$process.CreationDate).ToUniversalTime().ToString("o")}else{""}
        }
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Read process information" -Exception $_.Exception -Context @{ProcessId=$ProcessIdValue} -Severity "MEDIUM"
        return $null
    }
}


function Test-ProcessIdentityMatch {
    param($ExpectedProcess)

    if (-not $ExpectedProcess -or -not $ExpectedProcess.ProcessId) { return $false }
    $current = Get-ProcessInfo ([int]$ExpectedProcess.ProcessId)
    if (-not $current) { return $false }

    return (
        ([string]$current.ExecutablePath -ieq [string]$ExpectedProcess.ExecutablePath) -and
        ([string]$current.CreationDate -eq [string]$ExpectedProcess.CreationDate)
    )
}

function Test-RandomishSegment {
    param([string]$Path)
    if (-not $Path) { return $false }
    foreach ($segment in ($Path -split '[\\/]')) {
        if ($segment -match '^[a-z0-9]{8,20}$' -and $segment -match '[a-z]' -and $segment -match '[0-9]') {
            return $true
        }
    }
    return $false
}

function Get-FileSignatureStatus {
    param([string]$Path,[hashtable]$Timings)
    if (-not $Path) { return $null }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return 'Missing' }
    try {
        return Get-SentinelContentSignatureStatus $Path -Timings $Timings
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Read Authenticode signature" -Exception $_.Exception -Context @{Path=$Path} -Severity "MEDIUM"
        return 'Unavailable'
    }
}

function Get-ProcessScore {
    param($ProcessInfo,[hashtable]$Timings,[switch]$RecordedIdentity)
    $phase=if($Timings){[Diagnostics.Stopwatch]::StartNew()}else{$null}
    try{$internal=Test-SentinelInternalResponse -Root $Root -ProcessInfo $ProcessInfo}
    finally{if($Timings){$Timings.InternalResponseSeconds+=$phase.Elapsed.TotalSeconds}}
    if ($internal) { return [pscustomobject]@{Score=0;Reasons=@('Verified SentinelLocal response invocation')} }
    $score=0
    $reasons=New-Object System.Collections.Generic.List[string]
    $path=[string]$ProcessInfo.ExecutablePath
    $name=[string]$ProcessInfo.Name
    $commandLine=[string]$ProcessInfo.CommandLine

    if ($name -ieq "EnergyDevice64.exe") { $score+=95; $reasons.Add("Known suspicious EnergyDevice64 filename") }
    if ($path -match '(?i)\\ProgramData\\InProcSvr32\\') { $score+=85; $reasons.Add("Executed from ProgramData\InProcSvr32") }

    if ($path -match '(?i)\\ProgramData\\Google\\(Chrome|Update)\\') {
        $score+=40; $reasons.Add("Executed from nonstandard ProgramData\Google subtree")
        if (Test-RandomishSegment $path) { $score+=35; $reasons.Add("Random-looking ProgramData\Google directory") }
    }

    if ($path -match '(?i)\\AppData\\Local\\Temp\\|\\Windows\\Temp\\') {
        $score+=45; $reasons.Add("Executable launched from Temp")
    }

    if ($name -match '(?i)^(cmd|mshta|wscript|cscript|powershell|pwsh|rundll32|regsvr32|certutil|bitsadmin)\.exe$') {
        $score+=10; $reasons.Add("Living-off-the-land binary")
        if ($commandLine -match '(?i)(-enc|-encodedcommand|frombase64string|downloadstring|invoke-webrequest|\biwr\b|\bcurl\b|https?://)') {
            $score+=45; $reasons.Add("Suspicious script/network command line")
        }
    }

    $signatureAssessment=$null
    if($RecordedIdentity -and (Test-SentinelRecordedSignatureIdentity $ProcessInfo)){
        try{
            $signatureAssessment=Get-SentinelRecordedSignatureAssessment $ProcessInfo -Timings $Timings
            $signatureStatus=$signatureAssessment.ObservedStatus
        }catch{
            Write-SentinelError -Root $Root -Component 'Watcher' -Operation 'Assess recorded content signature' -Exception $_.Exception -Context @{Path=$path} -Severity MEDIUM
            $signatureStatus='Unavailable'
        }
    }else{$signatureStatus = Get-FileSignatureStatus $path -Timings $Timings}
    if ($signatureStatus -and [string]$signatureStatus -ne "Valid") {
        $score+=15
        if($signatureStatus -eq 'ObservedHashMismatch'){$reasons.Add('Recorded content hash could not be verified')}
        else{$reasons.Add("Executable is not validly signed")}
    }

    try {
        if ($path -match '(?i)\\ProgramData\\' -and (Test-Path -LiteralPath $path)) {
            if($Timings){$Timings.OriginalFilenameReads++;$phase.Restart()}
            try{$originalFilename = Get-SentinelOriginalFilename $path}
            finally{if($Timings){$Timings.OriginalFilenameSeconds+=$phase.Elapsed.TotalSeconds}}
            if ($originalFilename -and ([IO.Path]::GetFileName($path) -ne $originalFilename)) {
                $score+=25; $reasons.Add("Original filename differs while executing from ProgramData")
            }
        }
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Read original filename" -Exception $_.Exception -Context @{Path=$path} -Severity "MEDIUM"
    }

    return [pscustomobject]@{Score=$score;Reasons=@($reasons);SignatureAssessment=$signatureAssessment}
}

function Get-ImmediateNetworkSnapshot {
    param([int]$ProcessIdValue)

    if ($ProcessIdValue -le 0) { return @() }
    try {
        return @(Get-NetTCPConnection -OwningProcess $ProcessIdValue -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                Timestamp=(Get-Date).ToString("o")
                ProcessId=$ProcessIdValue
                State=$_.State
                LocalAddress=$_.LocalAddress
                LocalPort=$_.LocalPort
                RemoteAddress=$_.RemoteAddress
                RemotePort=$_.RemotePort
                PTR=$null
            }
        })
    } catch {
        # A newly-created process often has no socket yet or exits immediately.
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Capture immediate network snapshot" -Exception $_.Exception -Context @{ProcessId=$ProcessIdValue} -Severity "MEDIUM"
        return @()
    }
}

function Queue-SentinelResponse {
    param(
        [Parameter(Mandatory=$true)][string]$FilePath,
        [int]$ProcessIdValue = 0,
        [int]$Score = 0,
        [string[]]$Reasons = @(),
        [string]$Source = "Watcher",
        $ObservedProcess = $null
    )

    try {
        $normalizedPath = try { [IO.Path]::GetFullPath($FilePath).ToLowerInvariant() } catch { $FilePath.ToLowerInvariant() }
        $processIdentityPart = ""
        if ($ProcessIdValue -gt 0) {
            $creation = if ($ObservedProcess -and $ObservedProcess.CreationDate) { [string]$ObservedProcess.CreationDate } else { "" }
            $processIdentityPart = "|PID=" + $ProcessIdValue + "|CREATED=" + $creation
        }
        $contentIdentity = if($ObservedProcess -and $ObservedProcess.ObservedSHA256 -match '^[a-fA-F0-9]{64}$'){[string]$ObservedProcess.ObservedSHA256}else{Get-SentinelFileIdentity $FilePath}
        $pathKey = Get-SentinelStringHash ("PATH|" + $normalizedPath + $processIdentityPart + "|SHA256=" + $contentIdentity)
        $now = [datetimeoffset]::Now

        if ($responsePathDedupe.ContainsKey($pathKey)) {
            $previous = $responsePathDedupe[$pathKey]
            $age = ($now - $previous.LastQueued).TotalSeconds
            $priorityPromotion = (
                $Score -ge [int]$config.ResponseQueueHighScore -and
                [int]$previous.Score -lt [int]$config.ResponseQueueHighScore
            )
            if ($age -ge 0 -and $age -lt [int]$config.ResponseQueueDedupeSeconds -and -not $priorityPromotion) {
                [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
                    Type="ResponseQueueDeduplicated"
                    FilePath=$FilePath
                    ProcessId=$ProcessIdValue
                    Score=$Score
                    PreviousScore=[int]$previous.Score
                    AgeSeconds=[math]::Round($age,1)
                    Reason="A recent request for the same normalized path/process identity is already within the dedupe window."
                }))
                return
            }
        }

        $requestId = [guid]::NewGuid().ToString()
        $priority = if ($Score -ge [int]$config.ResponseQueueHighScore) { "High" } else { "Normal" }
        $queueDirectory = if ($priority -eq "High") { $responseQueueHigh } else { $responseQueueNormal }

        Assert-SentinelQueueCapacity -Root $Root -Config $config -Priority $priority
        $initialConnections = if ($ProcessIdValue -gt 0 -and $Score -ge [int]$config.ScorePolicy.DefenderCustomScan) {
            @(Get-ImmediateNetworkSnapshot $ProcessIdValue)
        } else {
            @()
        }

        $snapshotPath=''
        try {$snapshotPath=Save-SentinelObservedFile -Root $Root -Path $FilePath -ObservedSHA256 $contentIdentity -RequestId $requestId -Config $config}
        catch {Write-SentinelError -Root $Root -Component Watcher -Operation 'Capture observed file' -Exception $_.Exception -Context @{RequestId=$requestId;Path=$FilePath} -Severity HIGH}
        $request = [ordered]@{
            RequestId=$requestId
            QueuedAt=(Get-Date).ToString("o")
            Attempts=0
            Priority=$priority
            Source=$Source
            FilePath=$FilePath
            NormalizedPath=$normalizedPath
            PathDedupeKey=$pathKey
            ObservedSHA256=$contentIdentity
            SnapshotPath=$snapshotPath
            ProcessIdValue=$ProcessIdValue
            Score=$Score
            Reasons=@($Reasons)
            ObservedProcess=$ObservedProcess
            InitialConnections=@($initialConnections)
        }

        $baseName = "{0}_{1}.json" -f (Get-Date -Format "yyyyMMddHHmmssfff"),$requestId
        $finalPath = Join-Path $queueDirectory $baseName
        $publishMutex=Enter-SentinelLogLock (Join-Path $Root 'state\response-queue.publish')
        try{
            # Parent persistence and deferred Sysmon analysis are now separate
            # producers. Recheck their shared capacity before atomic publish.
            Assert-SentinelQueueCapacity -Root $Root -Config $config -Priority $priority
            Write-SentinelAtomicJson $finalPath $request
        }finally{$publishMutex.ReleaseMutex();$publishMutex.Dispose()}

        $responsePathDedupe[$pathKey] = [pscustomobject]@{LastQueued=$now;Score=$Score}
        Save-ResponsePathDedupe $pathKey

        [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
            Type="ResponseQueued"
            RequestId=$requestId
            Priority=$priority
            Source=$Source
            FilePath=$FilePath
            ProcessId=$ProcessIdValue
            Score=$Score
            InitialConnectionCount=$initialConnections.Count
        }))
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Queue response request" -Exception $_.Exception -Context @{FilePath=$FilePath;ProcessId=$ProcessIdValue;Score=$Score}
        throw
    }
}

function Get-PersistenceSnapshot {
    $items=New-Object System.Collections.Generic.List[object]
    try {
        $runPaths=@(
            "Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run",
            "Registry::HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
        )
        Get-ChildItem "Registry::HKEY_USERS" -ErrorAction Stop |
            Where-Object {$_.PSChildName -notmatch '_Classes$'} |
            ForEach-Object {
                $runPaths += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
            }

        foreach ($runPath in $runPaths) {
            if (Test-Path $runPath) {
                $object = Get-ItemProperty $runPath -ErrorAction Stop
                foreach ($property in $object.PSObject.Properties) {
                    if ($property.Name -notmatch '^PS') {
                        $items.Add([pscustomobject]@{Type="Run";Key="$runPath|$($property.Name)";Value=[string]$property.Value})
                    }
                }
            }
        }
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Snapshot Run persistence" -Exception $_.Exception
        throw
    }

    try {
        $startupDirectories=@("C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
        $startupDirectories += Get-ChildItem "C:\Users" -Directory -ErrorAction Stop | ForEach-Object {
            Join-Path $_.FullName "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
        }
        foreach ($startupDirectory in $startupDirectories) {
            if (Test-Path $startupDirectory) {
                Get-ChildItem $startupDirectory -Force -File -ErrorAction Stop | ForEach-Object {
                    $startupHash=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
                    $items.Add([pscustomobject]@{Type="Startup";Key=$_.FullName;Value="$($_.Length)|$($_.LastWriteTimeUtc.Ticks)|$startupHash"})
                }
            }
        }
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Snapshot Startup persistence" -Exception $_.Exception
        throw
    }

    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $task=$_
            $actionIndex=0
            foreach ($action in $task.Actions) {
                $items.Add([pscustomobject]@{Type="Task";Key="$($task.TaskPath)$($task.TaskName)|Action=$actionIndex";Value=(("{0} {1}" -f $action.Execute,$action.Arguments).Trim())})
                $actionIndex++
            }
        }
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Snapshot scheduled tasks" -Exception $_.Exception
        throw
    }

    try {
        Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {
            $items.Add([pscustomobject]@{Type="Service";Key=$_.Name;Value=("{0}|{1}|{2}" -f $_.StartName,$_.StartMode,$_.PathName)})
        }
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Snapshot services" -Exception $_.Exception
        throw
    }

    # New-Object wraps this generic list; PS 5.1's array binder can throw
    # "Argument types do not match". Convert explicitly before enumeration.
    return $items.ToArray()
}

. (Join-Path $PSScriptRoot 'WatcherPersistence.ps1')

. (Join-Path $PSScriptRoot 'WatcherDefender.ps1')

if($AnalysisOnly){
    $analysisHeartbeat=Join-Path $state 'sysmon-analysis-heartbeat.json'
    $lastFailure=[datetimeoffset]::MinValue
    function Write-AnalysisHeartbeat {
        Write-SentinelAtomicJson $analysisHeartbeat ([ordered]@{Version=$config.Version;Status='Running';ProcessId=$PID;LastUpdated=[datetimeoffset]::Now.ToString('o')})
    }
    while($true){
        Write-AnalysisHeartbeat
        try{
            $worked=Invoke-SentinelPendingSysmonAnalysis -Root $Root -Config $config -ScoreProcess {param($observed,$scoreTimings) Get-ProcessScore $observed -Timings $scoreTimings -RecordedIdentity} -QueueResponse {
                param($path,$processIdValue,$score,$observed)
                Queue-SentinelResponse -FilePath $path -ProcessIdValue $processIdValue -Score $score.Score -Reasons $score.Reasons -Source Sysmon -ObservedProcess $observed
            } -Progress {param($completed) Write-AnalysisHeartbeat}
            if(-not $worked){Start-Sleep -Seconds 1}
        }catch{
            if(([datetimeoffset]::Now-$lastFailure).TotalSeconds -ge 30){Write-SentinelError -Root $Root -Component SysmonAnalysis -Operation 'Evaluate durable batch' -Exception $_.Exception;$lastFailure=[datetimeoffset]::Now}
            Start-Sleep -Seconds 2
        }
    }
}

$script:analysisChild=$null
$script:analysisLastStart=[datetimeoffset]::MinValue
function Ensure-SysmonAnalyzer {
    if(-not $config.Sysmon.Enabled){return}
    # Adopt a verified surviving helper after an abrupt parent restart. Bind
    # its native handle and birth time before using it for lifecycle control.
    if(-not $script:analysisChild){
        try{
            $beat=Get-Content -LiteralPath (Join-Path $state 'sysmon-analysis-heartbeat.json') -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $recorded=Get-SentinelSysmonAnalysisProcess ([int]$beat.ProcessId)
            if(Test-SentinelSysmonAnalysisIdentity $Root $beat $recorded){
                $candidate=Get-Process -Id ([int]$beat.ProcessId) -ErrorAction Stop
                [void]$candidate.Handle
                if([math]::Abs(($candidate.StartTime.ToUniversalTime()-([datetime]$recorded.CreationDate).ToUniversalTime()).TotalMilliseconds) -le 1){$script:analysisChild=$candidate}else{$candidate.Dispose()}
            }
        }catch{}
    }
    if($script:analysisChild -and -not $script:analysisChild.HasExited){
        $elapsed=([datetime]::UtcNow-$script:analysisChild.StartTime.ToUniversalTime()).TotalSeconds
        if($elapsed -lt 30){return}
        $lastProgressAge=$elapsed
        try{$beat=Get-Content -LiteralPath (Join-Path $state 'sysmon-analysis-heartbeat.json') -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop;if([int]$beat.ProcessId -eq $script:analysisChild.Id){$lastProgressAge=([datetimeoffset]::Now-[datetimeoffset]$beat.LastUpdated).TotalSeconds}}catch{}
        if($lastProgressAge -ge -5 -and $lastProgressAge -le [math]::Max(120,[int]$config.ResponseTimeoutSeconds)){return}
        $script:analysisChild.Kill();[void]$script:analysisChild.WaitForExit(5000)
        [void](Write-SentinelJsonLine $alertLog ([ordered]@{Type='SysmonAnalyzerRestart';Severity='HIGH';Reason='Owned analyzer stopped making progress; durable work retained.'}))
    }
    if($script:analysisChild){$script:analysisChild.Dispose();$script:analysisChild=$null}
    if(([datetimeoffset]::Now-$script:analysisLastStart).TotalSeconds -lt 30){return}
    $script:analysisLastStart=[datetimeoffset]::Now
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $start.Arguments='-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Root "{1}" -AnalysisOnly' -f (Join-Path $PSScriptRoot 'Watcher.ps1'),$Root
    $start.UseShellExecute=$false;$start.CreateNoWindow=$true
    $script:analysisChild=[Diagnostics.Process]::Start($start)
}

try {
    $startupPhase='Load pending Defender detections'
    Load-PendingDefenderDetections

    $startedAt = Get-Date
    Write-TextLog "SentinelLocal v1.2.1 watcher started."

    $startupPhase='Register process-start monitor'
    $processMonitorMode=Initialize-SentinelProcessMonitor $config
    Ensure-SysmonAnalyzer

    $startupPhase='Capture initial persistence snapshot'
    $initialSnapshot=Get-PersistenceSnapshot
    $startupPhase='Commit initial persistence comparison'
    Update-SentinelPersistenceSnapshot -Root $Root -Current $initialSnapshot -Compare { param($old,$new) Compare-Persistence $old $new }
    $lastPersistence=Get-Date
    $lastHealth=(Get-Date).AddSeconds(-1 * [int]$config.DefenderHealthPollSeconds)
    $lastHeartbeat=(Get-Date).AddSeconds(-1 * [int]$config.HeartbeatSeconds)
    $lastRetention=(Get-Date).AddHours(-13)
    $lastFirewallCleanup=(Get-Date).AddSeconds(-1 * [int]$config.FirewallCleanupSeconds)

    $startupPhase='Initialize Defender cursor'
    $lastDefenderRecord=0L
    if (Test-Path -LiteralPath $defenderCursorPath) {
        $savedCursor=Get-Content -LiteralPath $defenderCursorPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        $lastDefenderRecord=[long]$savedCursor.RecordId
        $defenderCursorTime=[string]$savedCursor.TimeCreated
    }
    if (-not (Test-Path -LiteralPath $defenderCursorPath) -and (Test-Path $lastDefenderState)) {
        try {
            $lastDefenderRecord=[long](Get-Content -LiteralPath $lastDefenderState -Raw -ErrorAction Stop)
        } catch {
            Write-SentinelError -Root $Root -Component "Watcher" -Operation "Read Defender record cursor" -Exception $_.Exception -Severity "MEDIUM"
        }
    } elseif (-not (Test-Path -LiteralPath $defenderCursorPath)) {
        try {
            $event=Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 1 -ErrorAction Stop
            if ($event) { $lastDefenderRecord=[long]$event.RecordId; $defenderCursorTime=$event.TimeCreated.ToString('o'); Write-SentinelAtomicJson $defenderCursorPath ([ordered]@{RecordId=$lastDefenderRecord;TimeCreated=$defenderCursorTime}) }
        } catch {
            Write-SentinelError -Root $Root -Component "Watcher" -Operation "Initialize Defender record cursor" -Exception $_.Exception
        }
    }

    $startupPhase='Write initial heartbeat'
    Write-Heartbeat -LastDefenderRecordId $lastDefenderRecord -StartedAt $startedAt
} catch {
    Write-SentinelError -Root $Root -Component 'Watcher' -Operation 'Initialize monitoring' -Exception $_.Exception -Context @{
        Phase=$startupPhase;ErrorId=$_.FullyQualifiedErrorId;ScriptStackTrace=$_.ScriptStackTrace
    }
    throw
}

while ($true) {
    try {
        if($processMonitorMode -eq 'Sysmon') {Start-Sleep -Seconds ([int]$config.PollSeconds);$processEvent=$null}
        else {$processEvent=Wait-Event -SourceIdentifier "SentinelLocal.ProcessStart" -Timeout ([int]$config.PollSeconds)}
        if ($processEvent) {
            Invoke-SentinelVolatileObservation -Root $Root -Event $processEvent -Handler {
            param($processEvent)
            $processIdValue=[int]$processEvent.SourceEventArgs.NewEvent.ProcessID
            $processInfo=Get-ProcessInfo $processIdValue
            if ($processInfo) {
                $scoreResult=Get-ProcessScore $processInfo
                $excepted=Test-SentinelException -Path $processInfo.ExecutablePath -Config $config
                if ($scoreResult.Score -gt 0 -and $config.ScanReferencedScripts) {
                    foreach ($scriptTarget in @(Get-SentinelScriptTargets -ExecutablePath $processInfo.ExecutablePath -CommandLine $processInfo.CommandLine)) {
                        if (-not (Test-SentinelException -Path $scriptTarget -Config $config)) {
                            Queue-SentinelResponse -FilePath $scriptTarget -Score ([math]::Max($scoreResult.Score,[int]$config.ScorePolicy.DefenderCustomScan)) -Reasons (@($scoreResult.Reasons)+@('Referenced script static scan')) -Source 'ScriptArgument'
                        }
                    }
                    $decodedPath=Save-SentinelDecodedCommand -Root $Root -CommandLine $processInfo.CommandLine -ExecutablePath $processInfo.ExecutablePath
                    if ($decodedPath) { Queue-SentinelResponse -FilePath $decodedPath -Score ([math]::Max($scoreResult.Score,[int]$config.ScorePolicy.DefenderCustomScan)) -Reasons (@($scoreResult.Reasons)+@('Captured EncodedCommand static scan; never executed')) -Source 'DecodedScript' }
                    if ($processInfo.CommandLine -match '(?i)-(enc|encodedcommand)\b|https?://') {
                        [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{Type='ScriptContentContext';Severity='MEDIUM';Process=$processInfo;DecodedPayloadPath=$decodedPath;Reason='Decodable PowerShell payloads are captured for static scanning only; invalid/unsupported encoding and remote content remain unscanned. Runtime behavior still depends on Defender AMSI.'}))
                    }
                }
                if ($scoreResult.Score -ge [int]$config.ScorePolicy.DefenderCustomScan -and $processInfo.ExecutablePath -and -not $excepted) {
                    Queue-SentinelResponse -FilePath $processInfo.ExecutablePath -ProcessIdValue $processIdValue -Score $scoreResult.Score -Reasons $scoreResult.Reasons -Source "Process" -ObservedProcess $processInfo
                } elseif ($scoreResult.Score -gt 0) {
                    [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
                        Type="ProcessLowScore";Score=$scoreResult.Score;Reasons=$scoreResult.Reasons;Process=$processInfo
                    }))
                }

                if ($config.AutoKillHeuristicProcesses -and $scoreResult.Score -ge [int]$config.HeuristicKillThreshold -and -not $excepted) {
                    if (Test-ProcessIdentityMatch $processInfo) {
                        try {
                            Stop-Process -Id $processIdValue -Force -ErrorAction Stop
                        } catch {
                            Write-SentinelError -Root $Root -Component "Watcher" -Operation "Heuristic process stop" -Exception $_.Exception -Context @{ProcessId=$processIdValue;Score=$scoreResult.Score}
                        }
                    } else {
                        [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{
                            Type="ProcessStopSkipped"
                            Severity="MEDIUM"
                            ProcessId=$processIdValue
                            Path=$processInfo.ExecutablePath
                            CreationDate=$processInfo.CreationDate
                            Reason="PID/path/creation-time identity no longer matches; possible process exit or PID reuse."
                        }))
                    }
                }
            }
            if (-not $processInfo) {
                [void](Write-SentinelJsonLine -Path $alertLog -Data ([ordered]@{Type='ProcessObservationGap';Severity='MEDIUM';ProcessId=$processIdValue;ProcessName=[string]$processEvent.SourceEventArgs.NewEvent.ProcessName;Reason='Process ended before metadata capture. Enable existing Sysmon process-create telemetry for durable metadata.'}))
            }
            } # Volatile event acknowledgement runs in finally.
        }
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Process-start event loop" -Exception $_.Exception
    }

    $recordRef=[ref]$lastDefenderRecord
    Handle-DefenderEvents $recordRef
    $lastDefenderRecord=$recordRef.Value
    try {
        Set-Content -LiteralPath $lastDefenderState -Value $lastDefenderRecord -Encoding ASCII -ErrorAction Stop
    } catch {
        Write-SentinelError -Root $Root -Component "Watcher" -Operation "Save Defender record cursor" -Exception $_.Exception
    }

    Check-UnresolvedDefenderDetections
    if ($config.Sysmon.Enabled) {
        try {
            Ensure-SysmonAnalyzer
            Receive-SentinelSysmonBatch -Root $Root -Config $config
        } catch { Write-SentinelError -Root $Root -Component Sysmon -Operation 'Read events' -Exception $_.Exception }
    }

    if (((Get-Date)-$lastPersistence).TotalSeconds -ge [int]$config.PersistencePollSeconds) {
        try {
            $newSnapshot=Get-PersistenceSnapshot
            Update-SentinelPersistenceSnapshot -Root $Root -Current $newSnapshot -Compare { param($old,$new) Compare-Persistence $old $new }
            $lastPersistence=Get-Date
        } catch { Write-SentinelError -Root $Root -Component Watcher -Operation 'Durable persistence comparison' -Exception $_.Exception; $lastPersistence=Get-Date }
    }

    if (((Get-Date)-$lastHealth).TotalSeconds -ge [int]$config.DefenderHealthPollSeconds) {
        try {
            & (Join-Path $Root "DefenderHealth.ps1") -Root $Root -Quiet
        } catch {
            Write-SentinelError -Root $Root -Component "Watcher" -Operation "Scheduled Defender health check" -Exception $_.Exception
        }
        Check-IntegrityMonitorHeartbeat
        $lastHealth=Get-Date
    }

    if (((Get-Date)-$lastHeartbeat).TotalSeconds -ge [int]$config.HeartbeatSeconds) {
        Write-Heartbeat -LastDefenderRecordId $lastDefenderRecord -StartedAt $startedAt
        $lastHeartbeat=Get-Date
    }

    if (((Get-Date)-$lastFirewallCleanup).TotalSeconds -ge [int]$config.FirewallCleanupSeconds) {
        Remove-ExpiredSentinelFirewallRules -Root $Root
        $lastFirewallCleanup=Get-Date
    }

    if (((Get-Date)-$lastRetention).TotalHours -ge 12) {
        Invoke-SentinelRetention -Root $Root -MaxLogDays ([int]$config.MaxLogDays)
        $lastRetention=Get-Date
    }
}
