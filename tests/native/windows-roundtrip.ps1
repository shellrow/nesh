# Run in an elevated PowerShell in a disposable Windows guest.
param([Parameter(Mandatory=$true)][string]$Binary)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$Binary = (Resolve-Path $Binary).Path
function Invoke-Nesh([string[]]$Arguments) {
    $result = & $Binary --json @Arguments
    if ($LASTEXITCODE -ne 0) { throw "nesh failed during $($Arguments -join ' ')" }
    return ($result | ConvertFrom-Json).data
}
# Install test-owned instances of the inbox Microsoft loopback driver.
# Use the instance ID returned by SetupAPI for cleanup, even on driver failure.
Add-Type @'
using System;
using System.Text;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class TestAdapter {
    [StructLayout(LayoutKind.Sequential)]
    struct Device { public int Size; public Guid ClassGuid; public uint DevInst; public IntPtr Reserved; }
    [DllImport("setupapi.dll",SetLastError=true)] static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid cls,IntPtr owner);
    [DllImport("setupapi.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool SetupDiCreateDeviceInfoW(IntPtr set,string name,ref Guid cls,string desc,IntPtr owner,uint flags,ref Device dev);
    [DllImport("setupapi.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool SetupDiSetDeviceRegistryPropertyW(IntPtr set,ref Device dev,uint prop,byte[] value,uint size);
    [DllImport("setupapi.dll",SetLastError=true)] static extern bool SetupDiCallClassInstaller(uint fn,IntPtr set,ref Device dev);
    [DllImport("setupapi.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool SetupDiGetDeviceInstanceIdW(IntPtr set,ref Device dev,StringBuilder id,int size,out int needed);
    [DllImport("setupapi.dll")] static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
    [DllImport("newdev.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr owner,string hw,string inf,uint flags,out bool reboot);
    static void Check(bool ok) { if(!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    public static string Create() {
        Guid cls=new Guid("4d36e972-e325-11ce-bfc1-08002be10318");
        IntPtr set=SetupDiCreateDeviceInfoList(ref cls,IntPtr.Zero);
        if(set==new IntPtr(-1))throw new Win32Exception(Marshal.GetLastWin32Error());
        var dev=new Device();dev.Size=Marshal.SizeOf(dev);
        try {
            Check(SetupDiCreateDeviceInfoW(set,"Net",ref cls,null,IntPtr.Zero,1,ref dev));
            byte[] hw=Encoding.Unicode.GetBytes("*msloop\0\0");
            Check(SetupDiSetDeviceRegistryPropertyW(set,ref dev,1,hw,(uint)hw.Length));
            Check(SetupDiCallClassInstaller(0x19,set,ref dev));
            var buf=new StringBuilder(512);int needed;
            try { Check(SetupDiGetDeviceInstanceIdW(set,ref dev,buf,512,out needed)); }
            catch { SetupDiCallClassInstaller(5,set,ref dev); throw; }
            return buf.ToString();
        } finally { SetupDiDestroyDeviceInfoList(set); }
    }
}
'@
if (Get-CimInstance Win32_PnPEntity | Where-Object { $_.HardwareID -contains '*msloop' }) {
    throw 'Use a fresh guest without an existing Microsoft loopback test adapter.'
}
$monitor = $null
$events = $null
$monitorErr = $null
$instances = New-Object 'System.Collections.Generic.List[string]'
try {
    $instance = [TestAdapter]::Create()
    $instances.Add($instance)
    $reboot = $false
    $ok = [TestAdapter]::UpdateDriverForPlugAndPlayDevicesW([IntPtr]::Zero,'*msloop',"$env:SystemRoot\INF\netloop.inf",1,[ref]$reboot)
    if (!$ok -or $reboot) { throw "Inbox loopback driver installation failed or needs reboot." }
    $adapter = $null
    for ($i=0; $i -lt 20 -and !$adapter; $i++) {
        Start-Sleep -Milliseconds 500
        $adapter = Get-NetAdapter -IncludeHidden | Where-Object { $_.PnPDeviceID -eq $instance } | Select-Object -First 1
    }
    if (!$adapter) { throw 'Test adapter did not appear' }
    $index = $adapter.ifIndex
    $dev = "guid:$($adapter.InterfaceGuid.ToString().Trim('{}').ToLowerInvariant())"
    & "$PSScriptRoot/windows-denied.ps1" -Binary $Binary -Device $dev
    Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -NlMtuBytes 1470 -PolicyStore ActiveStore
    Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6 -NlMtuBytes 1480 -PolicyStore ActiveStore
    $env:NESH_TEST_LOOPBACK_GUID = $dev
    try {
        & cargo test --locked --lib windows_native_family_compensation -- --ignored --nocapture
        if ($LASTEXITCODE -ne 0) { throw 'Native per-family compensation failed' }
    } finally { Remove-Item Env:NESH_TEST_LOOPBACK_GUID }
    if ((Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4).NlMtu -ne 1470 -or
        (Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6).NlMtu -ne 1480) {
        throw 'Compensation did not restore both independent MTUs'
    }
    Write-Output 'Verified unequal family MTUs after injected failures and native compensation'
    $race = Join-Path (Split-Path $Binary -Parent) 'address-race.exe'
    $raceAddress = '198.18.253.201'
    if (Get-NetIPAddress -InterfaceIndex $index -IPAddress $raceAddress -ErrorAction SilentlyContinue) { throw 'Test alias already exists' }
    foreach ($verb in @('add','delete')) {
        & $race $Binary $verb "$raceAddress/32" $dev
        if ($LASTEXITCODE -ne 0) { throw "Concurrent address $verb failed" }
        $rows = @(Get-NetIPAddress -InterfaceIndex $index -IPAddress $raceAddress -ErrorAction SilentlyContinue)
        if (($verb -eq 'add' -and $rows.Count -ne 1) -or ($verb -eq 'delete' -and $rows.Count -ne 0)) { throw 'Unexpected concurrent write result' }
    }
    $eventOracle = Join-Path (Split-Path $Binary -Parent) 'event-oracle.exe'
    $events = [IO.Path]::GetTempFileName()
    $monitorErr = [IO.Path]::GetTempFileName()
    $monitor = Start-Process -FilePath $Binary -ArgumentList '--json monitor --topic address --topic route --topic neighbor --topic dns --initial --interval 100' -NoNewWindow -RedirectStandardOutput $events -RedirectStandardError $monitorErr -PassThru
    function Observe([string]$Topic, [string]$Action, [string]$Address) {
        & $eventOracle $events $Topic $Action $dev $Address
        if ($LASTEXITCODE -ne 0) { throw "Missing $Topic $Action in notification stream" }
    }
    Observe 'control' 'ready' '-'

    $snapshot = Invoke-Nesh @('if','show',$dev)
    $plan = Invoke-Nesh @('if','set',$dev,'--mtu','1400','--dry-run')
    if ($plan.status -ne 'planned') { throw 'Unexpected dry-run result' }
    $null = Invoke-Nesh @('if','set',$dev,'--mtu','1400')
    if ((Get-NetIPInterface -InterfaceIndex $index | Where-Object {$_.NlMtu -ne 1400})) { throw 'MTU differs from oracle' }
    if ((Invoke-Nesh @('if','set',$dev,'--mtu','1400')).status -ne 'unchanged') { throw 'Repeated MTU request changed the link' }
    $null = Invoke-Nesh @('if','set',$dev,'--state','down')
    $down = Get-NetAdapter -IncludeHidden -InterfaceIndex $index
    if ($down.AdminStatus -ne 'Down') { throw 'Administrative down differs from oracle' }
    $null = Invoke-Nesh @('if','set',$dev,'--state','up')
    $up = Get-NetAdapter -IncludeHidden -InterfaceIndex $index
    if ($up.AdminStatus -ne 'Up') { throw 'Administrative up differs from oracle' }
    Write-Output 'Verified per-family MTU and administrative up/down readback'
    foreach ($v in @(
        @{Local='192.0.2.13/24'; Peer='192.0.2.14'; Neighbor='192.0.2.22'; Prefix='198.51.100.0/24'; Dest='198.51.100.10'},
        @{Local='2001:db8:1::13/64'; Peer='2001:db8:1::14'; Neighbor='2001:db8:1::22'; Prefix='2001:db8:2::/64'; Dest='2001:db8:2::10'}
    )) {
        $null = Invoke-Nesh @('addr','add',$v.Local,'--dev',$dev)
        Observe 'address' 'add' ($v.Local -split '/')[0]
        if ((Invoke-Nesh @('addr','add',$v.Local,'--dev',$dev)).status -ne 'unchanged') { throw 'Duplicate address add changed the assignment' }
        $alias = if ($v.Local.Contains(':')) { '2001:db8:1::99/128' } else { '192.0.2.99/32' }
        $wrong = if ($v.Local.Contains(':')) { '2001:db8:1::99/127' } else { '192.0.2.99/31' }
        $null = Invoke-Nesh @('addr','add',$alias,'--dev',$dev)
        try {
            $ErrorActionPreference = 'Continue'
            $errorRecord = & $Binary --json addr delete $wrong --dev $dev 2>&1
        } finally { $ErrorActionPreference = 'Stop' }
        if ($LASTEXITCODE -ne 3 -or "$errorRecord" -notmatch 'not_found') { throw 'Wrong-prefix delete was not refused' }
        if (!(Get-NetIPAddress -InterfaceIndex $index -IPAddress ($alias -split '/')[0])) { throw 'Wrong-prefix delete removed the host alias' }
        $null = Invoke-Nesh @('addr','delete',$alias,'--dev',$dev)
        if (!(Get-NetIPAddress -InterfaceIndex $index -IPAddress ($v.Local -split '/')[0])) { throw 'Missing address' }
        $deadline = (Get-Date).AddSeconds(45)
        do {
            $assignment = Get-NetIPAddress -InterfaceIndex $index -IPAddress ($v.Local -split '/')[0]
            if ($assignment.AddressState -eq 'Preferred') { break }
            if ($assignment.AddressState -eq 'Duplicate' -or (Get-Date) -gt $deadline) { throw "Address readiness failed: $($assignment.AddressState)" }
            Start-Sleep -Milliseconds 250
        } while ($true)
        $null = Invoke-Nesh @('neigh','add',$v.Neighbor,'--dev',$dev,'--lladdr','02:00:00:00:00:22')
        Observe 'neighbor' 'add' $v.Neighbor
        $null = Invoke-Nesh @('neigh','replace',$v.Neighbor,'--dev',$dev,'--lladdr','02:00:00:00:00:23')
        $neighbor = Get-NetNeighbor -InterfaceIndex $index -IPAddress $v.Neighbor
        if ($neighbor.LinkLayerAddress -ne '02-00-00-00-00-23' -or $neighbor.State -ne 'Permanent') { throw 'Neighbor differs from oracle' }
        $null = Invoke-Nesh @('rt','add',$v.Prefix,'--dev',$dev,'--via',$v.Peer,'--metric','17')
        Observe 'route' 'add' ($v.Prefix -split '/')[0]
        $route = Get-NetRoute -InterfaceIndex $index -DestinationPrefix $v.Prefix
        if ($route.NextHop -ne $v.Peer -or $route.RouteMetric -ne 17) { throw 'Route differs from oracle' }
        $lookup = Invoke-Nesh @('rt','get',$v.Dest,'--dev',$dev)
        $metric = $lookup.route.native | Where-Object name -eq 'interface_metric'
        $family = if ($v.Peer.Contains(':')) { 'IPv6' } else { 'IPv4' }
        $interfaceMetric = (Get-NetIPInterface -InterfaceIndex $index -AddressFamily $family).InterfaceMetric
        if (!$metric -or [int]$metric.value -ne $interfaceMetric -or $lookup.route.context -notmatch '^compartment:[0-9]+$') { throw 'Route compartment or interface metric differs from IP Helper' }
        if ($lookup.selected_hop.via.address -ne $v.Peer) { throw 'Kernel lookup does not use test gateway' }
        if ($route.Publish -ne 'No') { throw 'A new static route was advertised' }
        Set-NetRoute -InputObject $route -Publish Yes -Confirm:$false
        $null = Invoke-Nesh @('rt','replace',$v.Prefix,'--dev',$dev,'--via',$v.Peer,'--metric','23')
        $preserved = Get-NetRoute -InterfaceIndex $index -DestinationPrefix $v.Prefix
        if ($preserved.RouteMetric -ne 23 -or $preserved.Publish -ne 'Yes') { throw 'Metric-only update changed route publication' }
        $null = Invoke-Nesh @('rt','replace',$v.Prefix,'--dev',$dev,'--metric','31')
        $route = Get-NetRoute -InterfaceIndex $index -DestinationPrefix $v.Prefix
        if ($route.Publish -ne 'Yes') { throw 'Gateway replacement changed route publication' }
        if (($route.NextHop -ne '0.0.0.0' -and $route.NextHop -ne '::') -or $route.RouteMetric -ne 31) { throw 'Rekeyed on-link route differs from oracle' }
        $same = Invoke-Nesh @('rt','replace',$v.Prefix,'--dev',$dev,'--metric','31')
        if ($same.status -ne 'unchanged') { throw 'Repeated replace changed the route' }
        Set-NetRoute -InputObject $route -ValidLifetime (New-TimeSpan -Minutes 10) -PreferredLifetime (New-TimeSpan -Minutes 5) -Confirm:$false
        try {
            $ErrorActionPreference = 'Continue'
            $refusal = & $Binary --json rt replace $v.Prefix --dev $dev --metric 32 --dry-run 2>&1
        } finally { $ErrorActionPreference = 'Stop' }
        if ($LASTEXITCODE -ne 6 -or "$refusal" -notmatch 'unsafe_side_effect') { throw 'Finite route lifetime was not protected' }
        $limited = Get-NetRoute -InterfaceIndex $index -DestinationPrefix $v.Prefix
        if ($limited.RouteMetric -ne 31 -or $limited.ValidLifetime.TotalSeconds -gt 600) { throw 'Finite route changed during planning' }
        $null = Invoke-Nesh @('rt','del',$v.Prefix,'--dev',$dev)
        $null = Invoke-Nesh @('neigh','del',$v.Neighbor,'--dev',$dev)
        Observe 'neighbor' 'remove' $v.Neighbor
        $null = Invoke-Nesh @('addr','del',$v.Local,'--dev',$dev)
        Observe 'address' 'remove' ($v.Local -split '/')[0]
        Write-Output "Verified address, route and neighbor operations for $($v.Local)"
    }
    $oracle = Join-Path (Split-Path $Binary -Parent) 'resolver-lookup.exe'
    if (!(Test-Path $oracle)) { throw 'Build the resolver-lookup helper in the same profile first' }
    if (Get-NetIPAddress -IPAddress '192.0.2.53' -ErrorAction SilentlyContinue) { throw 'Test DNS address is already assigned' }
    $null = New-NetIPAddress -InterfaceIndex $index -IPAddress '192.0.2.53' -PrefixLength 32 -PolicyStore ActiveStore
    $deadline = (Get-Date).AddSeconds(10)
    do {
        $state = (Get-NetIPAddress -InterfaceIndex $index -IPAddress '192.0.2.53').AddressState
        if ($state -eq 'Preferred') { break }
        Start-Sleep -Milliseconds 100
    } while ((Get-Date) -lt $deadline)
    if ($state -ne 'Preferred') { throw 'Task DNS address did not become usable' }
    $null = Invoke-Nesh @('dns','set','--dev',$dev,'--server','192.0.2.53','--server','2001:db8::53','--search','lab.example')
    Observe 'dns' 'change' '192.0.2.53'
    $servers = (Get-DnsClientServerAddress -InterfaceIndex $index).ServerAddresses
    if (!($servers -contains '192.0.2.53') -or !($servers -contains '2001:db8::53')) { throw 'Resolver servers differ from oracle' }
    & $oracle '192.0.2.53:53' $index
    if ($LASTEXITCODE -ne 0) { throw 'Private system resolver lookup failed' }
    $null = Invoke-Nesh @('dns','clear','--dev',$dev,'--field','search')
    $servers = (Get-DnsClientServerAddress -InterfaceIndex $index).ServerAddresses
    if (!($servers -contains '192.0.2.53') -or !($servers -contains '2001:db8::53')) { throw 'Search clear removed manual servers' }
    $null = Invoke-Nesh @('dns','clear','--dev',$dev,'--field','both')
    $servers = (Get-DnsClientServerAddress -InterfaceIndex $index).ServerAddresses
    if ($servers -contains '192.0.2.53' -or $servers -contains '2001:db8::53') { throw 'Manual DNS servers survived clearing' }
    Write-Output 'Verified resolver set and clear'
    $statFiles = @([IO.Path]::GetTempFileName(), [IO.Path]::GetTempFileName(), [IO.Path]::GetTempFileName())
    $allStats = $focused = $null
    function Wait-Stat([scriptblock]$Condition) {
        $limit = (Get-Date).AddSeconds(12)
        while (!(& $Condition)) {
            if ((Get-Date) -ge $limit) { throw 'Timed out waiting for native statistics sample' }
            Start-Sleep -Milliseconds 100
        }
    }
    try {
        $allStats = Start-Process $Binary -ArgumentList '--json stats watch --interval 100' -NoNewWindow -RedirectStandardOutput $statFiles[0] -PassThru
        $focused = Start-Process $Binary -ArgumentList "--json stats watch --dev $dev --interval 100" -NoNewWindow -RedirectStandardOutput $statFiles[1] -RedirectStandardError $statFiles[2] -PassThru
        $null = $focused.Handle
        Wait-Stat { (Select-String -Quiet -SimpleMatch '"tick":"1"' $statFiles[0]) -and (Select-String -Quiet -SimpleMatch '"tick":"1"' $statFiles[1]) }
        & pnputil.exe /remove-device $instance | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Cannot remove statistics fixture' }
        $null = $instances.Remove($instance)
        if (!$focused.WaitForExit(12000) -or $focused.ExitCode -ne 6 -or !(Select-String -Quiet -SimpleMatch 'stale_target' $statFiles[2])) {
            throw "Removed adapter watch returned $($focused.ExitCode): $(Get-Content -Raw $statFiles[2])"
        }
        $replacement = [TestAdapter]::Create()
        $instances.Add($replacement)
        $ok = [TestAdapter]::UpdateDriverForPlugAndPlayDevicesW([IntPtr]::Zero,'*msloop',"$env:SystemRoot\INF\netloop.inf",1,[ref]$reboot)
        if (!$ok -or $reboot) { throw 'Cannot initialize the replacement adapter' }
        $newAdapter = $null
        $limit = (Get-Date).AddSeconds(10)
        do {
            $newAdapter = Get-NetAdapter -IncludeHidden | Where-Object PnPDeviceID -eq $replacement | Select-Object -First 1
            if (!$newAdapter) { Start-Sleep -Milliseconds 100 }
        } until ($newAdapter -or (Get-Date) -ge $limit)
        if (!$newAdapter) { throw 'Replacement adapter is missing from native inventory' }
        $newDev = "guid:$($newAdapter.InterfaceGuid.ToString().Trim('{}').ToLowerInvariant())"
        if ($newDev -eq $dev) { throw 'Re-created test adapter unexpectedly reused the old GUID' }
        Wait-Stat {
            $stream = [IO.File]::Open($statFiles[0], 'Open', 'Read', 'ReadWrite')
            $reader = New-Object IO.StreamReader($stream)
            try {
                while ($null -ne ($line = $reader.ReadLine())) {
                    if (!$line.Contains($newDev) -or !$line.EndsWith('}')) { continue }
                    $item = ($line | ConvertFrom-Json).data.items | Where-Object { $_.stats.dev -eq $newDev }
                    if ($item.discontinuity -eq 'new_interface' -and $null -eq $item.rx_bytes_per_s -and $null -eq $item.delta.rx_bytes) { return $true }
                }
                return $false
            } finally { $reader.Dispose() }
        }
        Write-Output 'Verified stale-target termination and a fresh statistics baseline after native adapter re-creation'
    } finally {
        foreach ($p in @($allStats,$focused)) { if ($p) { if (!$p.HasExited) { $p.Kill() }; $p.WaitForExit(); $p.Dispose() } }
        Remove-Item -LiteralPath $statFiles -Force
    }
} finally {
    if ($monitor) {
        if (!$monitor.HasExited) { $monitor.Kill() }
        $monitor.WaitForExit()
        $monitor.Dispose()
    }
    if ($events) { Remove-Item $events -ErrorAction SilentlyContinue }
    if ($monitorErr) { Remove-Item $monitorErr -ErrorAction SilentlyContinue }
    $deadline = (Get-Date).AddSeconds(20)
    $remaining = @($instances.ToArray())
    while ($remaining.Count -gt 0) {
        $remaining = @(Get-CimInstance Win32_PnPEntity | Where-Object {
            $_.PNPDeviceID -in $remaining -and $_.HardwareID -contains '*msloop'
        } | ForEach-Object { $_.PNPDeviceID })
        if (!$remaining) { break }
        if ((Get-Date) -ge $deadline) { throw "Cannot remove test adapters: $remaining" }
        foreach ($id in $remaining) {
            & pnputil.exe /remove-device $id | Out-Null
        }
        Start-Sleep -Milliseconds 250
    }
}
