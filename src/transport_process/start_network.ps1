$ErrorActionPreference = 'Stop'
$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
$task = $scheduler.GetFolder('\').GetTask(('STPT-Network-' + $env:STPT_SID))
$definition = $task.Definition
if ($definition.Principal.LogonType -ne 2 -or $definition.Principal.RunLevel -ne 0) {
    throw 'Expected a least-privilege S4U task'
}
if ($definition.Actions.Count -ne 1) { throw 'Expected a single transport action' }
$action = $definition.Actions.Item(1)
$arguments = '__stpt-transport-s4u ' + $env:STPT_SUPERVISOR_SID + ' $(Arg0) "' + $env:STPT_NETWORK_CONFIG + '"'
if ($action.Type -ne 0 -or $action.Path -ne $env:STPT_NETWORK_IMAGE -or $action.Arguments -ne $arguments) {
    throw 'Unexpected network task image, role or config path'
}
$null = $task.Run($env:STPT_INSTANCE)
