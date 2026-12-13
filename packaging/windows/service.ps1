#Requires -RunAsAdministrator
# Register an already provisioned binary, configuration and local service account.
[CmdletBinding(DefaultParameterSetName='Install')]
param(
    [Parameter(Mandatory)][string]$Binary,
    [Parameter(Mandatory)][string]$Config,
    [Parameter(Mandatory, ParameterSetName='Install')][pscredential]$Credential,
    [Parameter(ParameterSetName='Install')][switch]$Automatic,
    [Parameter(Mandatory, ParameterSetName='Remove')][switch]$Remove
)
$ErrorActionPreference = 'Stop'
$exe = Get-Item -LiteralPath $Binary
$file = Get-Item -LiteralPath $Config
if ($exe.PSIsContainer -or $file.PSIsContainer -or $exe.Extension -ne '.exe') {
    throw 'Expected an installed executable and configuration file'
}
$command = '"{0}" service --config "{1}"' -f $exe.FullName, $file.FullName
if ($Remove) {
    $current = Get-CimInstance Win32_Service -Filter "Name='STPT'"
    if (!$current -or $current.PathName -ne $command) {
        throw 'STPT service does not match these paths'
    }
    Stop-Service -Name STPT
    & sc.exe delete STPT
    if ($LASTEXITCODE) { throw 'Cannot delete STPT service' }
    return
}
$startup = if ($Automatic) { 'Automatic' } else { 'Manual' }
New-Service -Name STPT -BinaryPathName $command -Credential $Credential -StartupType $startup
