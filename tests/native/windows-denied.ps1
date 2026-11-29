# Execute the same binary with an ordinary local user's token on a test-owned adapter.
param([Parameter(Mandatory=$true)][string]$Binary, [Parameter(Mandatory=$true)][string]$Device)
$ErrorActionPreference = 'Stop'
$adapter = Get-NetAdapter -IncludeHidden | Where-Object { "guid:$($_.InterfaceGuid.ToString().Trim('{}'))" -eq $Device }
if (!$adapter -or $adapter.InterfaceDescription -notmatch 'Loopback Adapter') { throw 'Expected a test loopback adapter' }
$before = @(Get-NetIPInterface -InterfaceIndex $adapter.ifIndex | Sort-Object AddressFamily | ForEach-Object NlMtu)
if ($before -contains 1371) { throw 'Test MTU already in use' }
$id = [Guid]::NewGuid().ToString('N')
$user = "nesh$($id.Substring(0,12))"
$task = "nesh-denial-$id"
$dir = Join-Path $env:ProgramData $task
$account = $null
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $password = ConvertTo-SecureString ('A1!' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $account = New-LocalUser -Name $user -Password $password -AccountExpires (Get-Date).AddDays(1)
    Copy-Item $Binary (Join-Path $dir 'nesh.exe')
    & icacls $dir /grant "*$($account.SID.Value):(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not grant fixture access' }
    function Invoke-Restricted([string]$Arguments) {
        $info = New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName = Join-Path $dir 'nesh.exe'
        $info.Arguments = $Arguments
        $info.WorkingDirectory = $dir
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.LoadUserProfile = $true
        $info.UserName = $user
        $info.Domain = $env:COMPUTERNAME
        $info.Password = $password
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $process = [System.Diagnostics.Process]::Start($info)
        try {
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (!$process.WaitForExit(30000)) { $process.Kill(); throw 'Standard-user command timed out' }
            return @{Code=$process.ExitCode; Stdout=$stdout.Result; Stderr=$stderr.Result}
        } finally { $process.Dispose() }
    }
    $read = Invoke-Restricted "--json if show $Device"
    if ($read.Code -ne 0 -or ($read.Stdout | ConvertFrom-Json).schema_version -ne 1) { throw "Standard-user read failed: $($read.Code) $($read.Stderr)" }
    foreach ($arguments in @("addr --dev $Device", "rt --dev $Device", "neigh --dev $Device",
                             "dns --dev $Device", "stats --dev $Device", 'sock --owners',
                             "capabilities --dev $Device", 'monitor --topic stats --initial --count 1')) {
        $read = Invoke-Restricted "--json $arguments"
        if ($read.Code -eq 4) {
            if ($read.Stdout -or ($read.Stderr | ConvertFrom-Json).error.code -ne 'permission_denied') { throw "Unstructured permission denial for $arguments" }
        } elseif ($read.Code -ne 0 -or $read.Stderr) { throw "Standard-user read failed for $arguments" }
        else {
            $records = @($read.Stdout.Trim() -split '\r?\n' | ForEach-Object { $_ | ConvertFrom-Json })
            if (!$records -or ($records | Where-Object schema_version -ne 1)) { throw "Invalid standard-user output for $arguments" }
            if ($arguments -eq 'sock --owners' -and !($records[0].issues | Where-Object code -eq 'visibility_limited')) { throw 'Missing restricted ownership scope' }
        }
    }
    $write = Invoke-Restricted "--json if set $Device --mtu 1371"
    if ($write.Code -ne 4 -or $write.Stdout -or ($write.Stderr | ConvertFrom-Json).error.code -ne 'permission_denied') {
        throw "Unexpected standard-user result: $($write.Code) $($write.Stderr)"
    }
    $after = @(Get-NetIPInterface -InterfaceIndex $adapter.ifIndex | Sort-Object AddressFamily | ForEach-Object NlMtu)
    if (Compare-Object $before $after) { throw 'Denied write changed an IP interface MTU' }
    foreach ($arguments in @("addr add 198.51.100.246/32 --dev $Device", "rt add 203.0.113.246/32 --dev $Device",
                             "neigh add 198.51.100.246 --dev $Device --lladdr 02:00:00:00:00:24",
                             "dns set --dev $Device --search denied.nesh.test")) {
        $denied = Invoke-Restricted "--json $arguments"
        if ($denied.Code -ne 4 -or $denied.Stdout -or ($denied.Stderr | ConvertFrom-Json).error.code -ne 'permission_denied') {
            throw "Unexpected restricted write result for $arguments ($($denied.Code)) $($denied.Stderr)"
        }
    }
    if ((Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress 198.51.100.246 -ErrorAction SilentlyContinue) -or
        (Get-NetRoute -InterfaceIndex $adapter.ifIndex -DestinationPrefix '203.0.113.246/32' -ErrorAction SilentlyContinue) -or
        (Get-NetNeighbor -InterfaceIndex $adapter.ifIndex -IPAddress 198.51.100.246 -ErrorAction SilentlyContinue)) { throw 'Denied writes left a test object' }
    Write-Output 'Verified standard-user resource views, ownership scope and protected address, route, neighbor and DNS changes'
    Write-Output 'Verified standard-user read, denied mutation and unchanged family MTUs'
} finally {
    if ($account) {
        Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $account.SID.Value -and !$_.Loaded } | Remove-CimInstance
        Remove-LocalUser -SID $account.SID
    }
    Remove-Item -LiteralPath $dir -Force -Recurse
}
