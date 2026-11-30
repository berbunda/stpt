# Run inside an elevated disposable Windows VM with stpt.exe and the windows_server test binary.
param([Parameter(Mandatory)][string]$Binary,[Parameter(Mandatory)][string]$TestBinary)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'session_batch_right_windows.ps1')
$root=Join-Path $env:SystemDrive ('stpt-session-'+[Guid]::NewGuid().ToString('N'))
$users=@()
$tasks=@()
$granted=@()
$collectors=@()
$scheduler=New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$folder=$scheduler.GetFolder('\')
function Set-AclForFixture([string[]]$options) {
    & icacls.exe @options | Out-Null
    if($LASTEXITCODE){throw 'Failed to protect test files'}
}
try {
    $transportName='stpt-'+[Guid]::NewGuid().ToString('N').Substring(0,12)
    $transportSecret=ConvertTo-SecureString ([Guid]::NewGuid().ToString('N')+'Aa1!') -AsPlainText -Force
    $transportUser=New-LocalUser -Name $transportName -Password $transportSecret
    $users+=$transportUser
    $transport=$transportUser.SID.Value
    $null=New-Item -ItemType Directory -Path $root
    Set-AclForFixture @($root,'/inheritance:r','/grant:r','*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F','*S-1-5-32-545:(X)')
    Set-AclForFixture @($root,'/setowner','*S-1-5-32-544')
    Set-AclForFixture @($root,'/grant',"*${transport}:RX")
    $bin=(New-Item -ItemType Directory "$root/bin").FullName
    Set-AclForFixture @($bin,'/grant','*S-1-5-32-545:(OI)(CI)RX')
    $exe=Join-Path $bin 'stpt.exe'
    Copy-Item -LiteralPath $Binary -Destination $exe
    $env:STPT_TEST_BINARY=$exe
    $env:STPT_TEST_CLIENT_HOME=(New-Item -ItemType Directory "$root/client").FullName
    $runtime=Join-Path (Split-Path -Parent $Binary) 'vcruntime140.dll'
    if(Test-Path -LiteralPath $runtime){Copy-Item -LiteralPath $runtime -Destination $bin}
    $keys=(New-Item -ItemType Directory "$root/keys").FullName
    Set-AclForFixture @($keys,'/grant',"*${transport}:(OI)(CI)RX")
    $audit=(New-Item -ItemType Directory "$root/audit").FullName
    Set-AclForFixture @($audit,'/inheritance:r','/grant:r','*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F')
    Set-AclForFixture @($audit,'/setowner','*S-1-5-32-544')
    $settings=@("identity_key='$root/server_key'","authorized_keys='$keys'","log_level='debug'","[windows_session_accounts]")
    foreach($role in 'OWNER','FOREIGN'){
        $name='stpt-'+[Guid]::NewGuid().ToString('N').Substring(0,12)
        $secret=ConvertTo-SecureString ([Guid]::NewGuid().ToString('N')+'Aa1!') -AsPlainText -Force
        try {
            $user=New-LocalUser -Name $name -Password $secret
            $users+=$user
            $sid=$user.SID.Value
            [StptProbeBatchLogon]::Set($user.SID,$true)
            $granted+=$user.SID
            $task=$scheduler.NewTask(0)
            $task.Settings.MultipleInstances=0 # Parallel
            $task.Settings.DisallowStartIfOnBatteries=$false
            $task.Settings.StopIfGoingOnBatteries=$false
            $task.Settings.ExecutionTimeLimit='PT0S'
            $task.Principal.UserId="$env:COMPUTERNAME\$name"
            $task.Principal.LogonType=2
            $task.Principal.RunLevel=0
            $action=$task.Actions.Create(0)
            $action.Path=$exe
            $action.Arguments='__stpt-session-s4u '+$transport+' $(Arg0)'
            $credential=[PSCredential]::new($task.Principal.UserId,$secret)
            $taskName="STPT-Session-$sid"
            $acl="D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;$transport)"
            $null=$folder.RegisterTaskDefinition($taskName,$task,2,$credential.UserName,$credential.GetNetworkCredential().Password,2,$acl)
            $tasks+=$taskName
        } finally {$credential=$null;$secret.Dispose()}
        $key="$root/$role.key"
        $pub=& $exe keygen -i $key
        if($LASTEXITCODE){throw 'keygen failed'}
        [IO.File]::WriteAllText("$keys/$name",($pub -join [Environment]::NewLine)+[Environment]::NewLine)
        [Environment]::SetEnvironmentVariable("STPT_TEST_$role",$name)
        [Environment]::SetEnvironmentVariable("STPT_TEST_${role}_SID",$sid)
        [Environment]::SetEnvironmentVariable("STPT_TEST_${role}_KEY",$key)
        $settings+="'$name'='$sid'"
    }
    $config="$root/server.toml"
    $accounts="['$env:STPT_TEST_OWNER','$env:STPT_TEST_FOREIGN']"
    $settings+=@('[audit]','mandatory=true','[history]',"disclosed_collect_accounts=$accounts","read_accounts=$accounts")
    [IO.File]::WriteAllLines($config,$settings)
    $env:STPT_TEST_FINGERPRINT=(& $exe server --config $config --fingerprint)
    if($LASTEXITCODE){throw 'fingerprint failed'}
    foreach($path in $config,"$root/server_key") {
        Set-AclForFixture @($path,'/setowner','*S-1-5-32-544')
        Set-AclForFixture @($path,'/grant',"*${transport}:R")
    }
    # A batch logon gives the transport and its PowerShell children their own
    # noninteractive Windows desktop, including when the fixture is run over SSH.
    $transportTemp=(New-Item -ItemType Directory "$root/transport-temp").FullName
    Set-AclForFixture @($transportTemp,'/grant',"*${transport}:(OI)(CI)F")
    $serverLog="$transportTemp/server.log"
    $wrapper=Join-Path $bin 'start-transport.ps1'
    [IO.File]::WriteAllLines($wrapper,@(
        'param($exe,$config,$log)',
        '$start=[Diagnostics.ProcessStartInfo]::new($exe,"server --config $config --listen 127.0.0.1:0")',
        '$start.UseShellExecute=$false; $start.CreateNoWindow=$true; $start.RedirectStandardError=$true',
        '$server=[Diagnostics.Process]::Start($start)',
        '$file=[IO.File]::Open($log,"CreateNew","Write","ReadWrite")',
        'try {$writer=[IO.StreamWriter]::new($file); $writer.AutoFlush=$true; while ($null -ne ($line=$server.StandardError.ReadLine())) {$writer.WriteLine($line)}; $server.WaitForExit()} finally {$file.Dispose()}'
    ))
    [StptProbeBatchLogon]::Set($transportUser.SID,$true)
    $granted+=$transportUser.SID
    $task=$scheduler.NewTask(0)
    $task.Settings.DisallowStartIfOnBatteries=$false
    $task.Settings.StopIfGoingOnBatteries=$false
    $task.Principal.UserId="$env:COMPUTERNAME\$transportName"
    $task.Principal.LogonType=2
    $action=$task.Actions.Create(0)
    $action.Path="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $action.Arguments="-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $wrapper $exe $config $serverLog"
    $credential=[PSCredential]::new($task.Principal.UserId,$transportSecret)
    $taskName="STPT-Transport-$transport"
    $registered=$folder.RegisterTaskDefinition($taskName,$task,2,$credential.UserName,$credential.GetNetworkCredential().Password,2,$null)
    $tasks+=$taskName
    $null=$registered.Run($null)
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $env:STPT_TEST_PORT=$null
    $started=@{}
    while($clock.Elapsed.TotalSeconds -lt 50) {
        if(!$server){
            $instance=Get-CimInstance Win32_Process -Filter "Name='stpt.exe'" | Where-Object {
                $_.ExecutablePath -eq $exe -and $_.CommandLine.Contains($config)
            } | Select-Object -First 1
            if($instance -and (Invoke-CimMethod -InputObject $instance -MethodName GetOwnerSid).Sid -eq $transport){
                $server=[Diagnostics.Process]::GetProcessById($instance.ProcessId)
                $null=$server.Handle
            }
        }
        if($server){
            $startupLog=Get-Content -LiteralPath $serverLog -Raw -ErrorAction SilentlyContinue
            if($server.HasExited){throw "Server exited: $startupLog"}
            foreach($role in 'audit','history'){
                if(!$started[$role] -and $startupLog -match "waiting for local $role collector"){
                    $arguments=@("$role-collector",'--server-pid',$server.Id)
                    if($role -eq 'audit'){$arguments+=@('--directory',$audit)}
                    $collectors+=Start-Process $exe -ArgumentList $arguments -WindowStyle Hidden -PassThru -RedirectStandardError "$root/$role.log"
                    $started[$role]=$true
                }
            }
            if($startupLog -match 'listening.*127\.0\.0\.1:(\d+)'){$env:STPT_TEST_PORT=$matches[1];break}
        }
        Start-Sleep -Milliseconds 100
    }
    if(!$env:STPT_TEST_PORT){throw "Server readiness failed: $startupLog"}
    & $TestBinary --exact two_windows_accounts_cannot_attach_to_each_others_retained_sessions --ignored
    $result=$LASTEXITCODE
    if (!$result) {
        & $TestBinary --exact two_s4u_accounts_reconnect_to_their_own_conpty_sessions --ignored
        $result=$LASTEXITCODE
    }
    if (!$result) {
        & $TestBinary --exact s4u_session_local_and_history_require_the_target_job --ignored
        $result=$LASTEXITCODE
    }
    $server.Kill()
    $server.WaitForExit()
    if($result){
        foreach($taskName in $tasks){
            $info=Get-ScheduledTaskInfo -TaskName $taskName
            Write-Output "$taskName last=$($info.LastRunTime) result=$($info.LastTaskResult)"
        }
        throw "Windows Session regression failed: $(Get-Content -LiteralPath $serverLog -Raw)"
    }
} finally {
    if($server -and !$server.HasExited){$server.Kill();$server.WaitForExit()}
    foreach($collector in $collectors){if(!$collector.WaitForExit(3000)){$collector.Kill();$collector.WaitForExit()}}
    foreach($taskName in $tasks){Stop-ScheduledTask -TaskName $taskName; Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
    foreach($sid in $granted){[StptProbeBatchLogon]::Set($sid,$false)}
    foreach($user in $users){Remove-LocalUser -SID $user.SID}
    if($transportSecret){$transportSecret.Dispose()}
    if((Resolve-Path -LiteralPath $root).Path -eq $root){Remove-Item -Recurse -Force -LiteralPath $root}
}
