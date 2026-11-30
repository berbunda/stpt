# Native prerequisite for the RJ001 Session broker. Run elevated in a disposable Windows guest.
# Neither account is logged on interactively. Task Scheduler obtains both tokens through S4U.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$tasks = @()
$users = @()
$batchSids = @()
$seen = @()
. (Join-Path $PSScriptRoot 'session_batch_right_windows.ps1')
$scheduler = New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$folder = $scheduler.GetFolder('\')
function Get-ProbeEvents($taskName, $since) {
    # Only read records for this randomly named test identity/task.
    $milliseconds = [int]((Get-Date) - $since).TotalMilliseconds + 2000
    foreach ($log in 'Microsoft-Windows-TaskScheduler/Operational','Security') {
        $selector = if ($log -eq 'Security') {
            "System[EventID=4625 and TimeCreated[timediff(@SystemTime) <= $milliseconds]] and EventData[Data[@Name='TargetUserName']='$taskName']"
        } else {
            "System[TimeCreated[timediff(@SystemTime) <= $milliseconds]] and EventData[Data[@Name='TaskName']='\$taskName']"
        }
        try {
            if (!(Get-WinEvent -ListLog $log -ErrorAction Stop).IsEnabled) {"$log disabled"; continue}
            $events = Get-WinEvent -LogName $log -FilterXPath "*[$selector]" -MaxEvents 8 -ErrorAction Stop
            foreach ($event in $events) {
                $fields = ([xml]$event.ToXml()).Event.EventData.Data | Where-Object {
                    $_.Name -in 'ResultCode','ErrorValue','Status','SubStatus','LogonType'
                } | ForEach-Object { "$($_.Name)=$($_.'#text')" }
                "$log event=$($event.Id) $($fields -join ' ')"
            }
        } catch {
            "$log : $($_.Exception.Message)"
        }
    }
}
function Invoke-ProbeRun($task, $user, $marker, $phase) {
    $since = Get-Date
    try {
        $instance = $task.Run($null)
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            $process = Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop |
                Where-Object { $_.CommandLine -like "*$marker*" }
            if ($process) {break}
            Start-Sleep -Milliseconds 200
        } while ($timer.Elapsed.TotalSeconds -lt 40)
        if (@($process).Count -ne 1 -or !$process) {throw 'No unique marked PowerShell process observed'}
        $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid -ErrorAction Stop
        if ($owner.ReturnValue -ne 0 -or $owner.Sid -ne $user.SID.Value) {throw 'Process SID mismatch'}
        $process.ProcessId
    } catch {
        $reason = $_.Exception.Message
        $status = $folder.GetTask($user.Name)
        $events = Get-ProbeEvents $user.Name $since
        throw ("S4U {0}, {1}: {2}; taskState={3}, lastResult=0x{4:X8}, instance={5}{6}{7}" -f
            $phase,$user.Name,$reason,$status.State,$status.LastTaskResult,$instance.InstanceGuid,
            [Environment]::NewLine,($events -join [Environment]::NewLine))
    }
}

try {
    foreach ($index in 1,2) {
        $name = 'stpt-' + [Guid]::NewGuid().ToString('N').Substring(0,12)
        $secret = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + 'aA1!') -AsPlainText -Force
        try {
            $user = New-LocalUser -Name $name -Password $secret -ErrorAction Stop
            $users += $user
            [StptProbeBatchLogon]::Set($user.SID, $true)
            $batchSids += $user.SID
            $marker = [Guid]::NewGuid().ToString('N')
            $account = "$env:COMPUTERNAME\$name"
            $definition = $scheduler.NewTask(0)
            $definition.Settings.DisallowStartIfOnBatteries = $false
            $definition.Settings.StopIfGoingOnBatteries = $false
            $definition.Principal.UserId = $account
            $definition.Principal.LogonType = 2 # TASK_LOGON_S4U
            $definition.Principal.RunLevel = 0 # TASK_RUNLEVEL_LUA
            $action = $definition.Actions.Create(0) # TASK_ACTION_EXEC
            $action.Path = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
            $action.Arguments = "-NoProfile -NonInteractive -Command `"Start-Sleep -Seconds 90 # $marker`""
            # Cross-account registration by an administrator requires the new user's
            # credential once. S4U remains the task logon type at registration and run.
            $credential = [PSCredential]::new($account, $secret)
            try {
                $registered = $folder.RegisterTaskDefinition($name, $definition, 2,
                    $account, $credential.GetNetworkCredential().Password, 2, $null)
            } catch {
                $cause = $_.Exception.GetBaseException()
                throw ('S4U registration for {0} failed (0x{1:X8}): {2}' -f $account,$cause.HResult,$cause.Message)
            }
            $tasks += $name
        } finally {
            $credential = $null
            $secret.Dispose()
        }
        if ($registered.Definition.Principal.LogonType -ne 2) {throw "Unexpected task logon type for $name"}
        $firstPid = Invoke-ProbeRun $registered $user $marker 'before password change'
        $registered.Stop(0)
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while ((Get-Process -Id $firstPid -ErrorAction SilentlyContinue) -or $folder.GetTask($name).State -in 2,4) {
            if ($timer.Elapsed.TotalSeconds -gt 20) {throw "First S4U instance did not stop for $name"}
            Start-Sleep -Milliseconds 200
        }
        # A successful launch must also work after the registration password expires.
        $replacement = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + 'aA1!') -AsPlainText -Force
        try {
            Set-LocalUser -SID $user.SID -Password $replacement -ErrorAction Stop
        } finally {
            $replacement.Dispose()
        }
        $null = Invoke-ProbeRun $registered $user $marker 'after password change'
        $seen += $user.SID.Value
    }
    if ($seen[0] -eq $seen[1]) {throw 'Expected distinct SIDs'}
} finally {
    foreach ($task in $tasks) {
        Stop-ScheduledTask -TaskName $task -ErrorAction Continue
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction Continue
    }
    $cleanupErrors = @()
    foreach ($sid in $batchSids) {
        try { [StptProbeBatchLogon]::Set($sid, $false) }
        catch { $cleanupErrors += "Revoke SeBatchLogonRight for ${sid}: $_" }
    }
    foreach ($user in $users) {
        try { Remove-LocalUser -SID $user.SID -ErrorAction Stop }
        catch { $cleanupErrors += "Remove $($user.SID): $_" }
    }
    if ($cleanupErrors) { Write-Error ($cleanupErrors -join [Environment]::NewLine) -ErrorAction Continue }
}
if ($cleanupErrors) { throw 'S4U fixture cleanup failed' }
"PASS S4U process tokens $($seen -join ', ')"
