# Check learned neighbors on an isolated Ethernet link with a reachable peer.
param([Parameter(Mandatory=$true)][string]$Binary, [Parameter(Mandatory=$true)][string]$Configuration)
$ErrorActionPreference = 'Stop'
$peer = Get-Content -LiteralPath $Configuration -Raw | ConvertFrom-Json
$guid = [guid]$peer.adapter_guid
$nic = @(Get-NetAdapter -IncludeHidden | Where-Object { [guid]$_.InterfaceGuid -eq $guid })
if ($nic.Count -ne 1) { throw 'Expected exactly one fixture adapter' }
$index = $nic[0].ifIndex
$dev = "guid:$($guid.ToString())"
$mac = $peer.link_address.ToLowerInvariant().Replace('-',':')
if ($mac -notmatch '^([0-9a-f]{2}:){5}[0-9a-f]{2}$') { throw 'Invalid expected peer link address' }
if (Get-NetRoute -InterfaceIndex $index | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','::/0') }) {
    throw 'The private peer adapter must have no default route'
}
function Read-Nesh([string[]]$Argv) {
    $native = & $Binary --json @Argv
    if ($LASTEXITCODE -ne 0) { throw "nesh failed during $($Argv -join ' ')" }
    return ($native | ConvertFrom-Json).data
}
function Address-Add([string]$Prefix) {
    $errorFile = [IO.Path]::GetTempFileName()
    try {
        $priorPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $null = & $Binary --json addr add $Prefix --dev $dev 2> $errorFile
            $code = $LASTEXITCODE
        } finally { $ErrorActionPreference = $priorPreference }
        if ($code -eq 0) { return 0 }
        if ($code -eq 6 -and (Select-String -Quiet -SimpleMatch 'duplicate_address' $errorFile)) { return 6 }
        throw "Unexpected duplicate-address diagnostic (exit $code)"
    } finally { Remove-Item -LiteralPath $errorFile }
}
foreach ($address in @($peer.ipv4, $peer.ipv6)) {
    $ip = [Net.IPAddress]::Parse($address)
    $limit = (Get-Date).AddSeconds(12)
    do {
        $routes = @(Find-NetRoute -RemoteIPAddress $ip.IPAddressToString -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties['NextHop'] })
        if ($routes.Count -eq 1 -and $routes[0].InterfaceIndex -eq $index -and $routes[0].NextHop -in @('0.0.0.0','::')) { break }
        Start-Sleep -Milliseconds 150
    } while ((Get-Date) -lt $limit)
    if ($routes.Count -ne 1 -or $routes[0].InterfaceIndex -ne $index -or $routes[0].NextHop -notin @('0.0.0.0','::')) {
        throw 'The private peer must be directly reachable through the specified adapter'
    }
    $family = if ($ip.AddressFamily -eq 'InterNetwork') { '4' } else { '6' }
    for ($pass=0; $pass -lt 2; $pass++) {
        $learned = $false
        for ($i=0; $i -lt 3; $i++) {
            & ping.exe "-$family" -n 1 -w 900 $address | Out-Null
            $row = Get-NetNeighbor -InterfaceIndex $index -IPAddress $address -ErrorAction SilentlyContinue
            if ($row -and $row.State -in @('Reachable','Stale','Delay','Probe') -and $row.LinkLayerAddress.Replace('-',':') -eq $mac) {
                $learned = $true; break
            }
        }
        if (!$learned) { throw "IPv$family resolution did not reach the independent Ethernet peer" }
        $seen = @((Read-Nesh @('neigh','list','--dev',$dev)).items | Where-Object { $_.ip.address -eq $address })
        if ($seen.Count -ne 1 -or $seen[0].permanent -ne $false -or $seen[0].link_address -ne $mac) { throw 'Incorrect learned mapping' }
        $removed = Read-Nesh @('neigh','delete',$address,'--dev',$dev)
        $row = Get-NetNeighbor -InterfaceIndex $index -IPAddress $address -ErrorAction SilentlyContinue
        if (!$removed.verified -or ($row -and ($row.State -notin @('Unreachable','Incomplete') -or $row.LinkLayerAddress -match '[1-9a-f]'))) {
            throw "IPv$family mapping survived deletion"
        }
        if ($removed.after | Where-Object { $null -ne $_.link_address -or $_.permanent }) { throw 'The after-image retained a link address' }
    }
    Write-Output "Verified learned IPv$family neighbor deletion, independent kernel readback and relearning"
}
$prefix = [int]$peer.ipv6_prefix_length
if ($prefix -lt 1 -or $prefix -gt 128) { throw 'Invalid fixture prefix' }
$assignment = "$($peer.ipv6)/$prefix"
if (Get-NetIPAddress -InterfaceIndex $index -IPAddress $peer.ipv6 -ErrorAction SilentlyContinue) { throw 'Test address already exists locally' }
try {
    $null = Address-Add $assignment
    $limit = (Get-Date).AddSeconds(12)
    do {
        $row = Get-NetIPAddress -InterfaceIndex $index -IPAddress $peer.ipv6
        if ($row.AddressState -eq 'Duplicate') { break }
        Start-Sleep -Milliseconds 100
    } while ((Get-Date) -lt $limit)
    if ($row.AddressState -ne 'Duplicate') { throw 'The kernel did not flag duplicate address detection' }
    $rows = @((Read-Nesh @('addr','list','--dev',$dev)).items | Where-Object { $_.local.address -eq $peer.ipv6 })
    if ($rows.Count -ne 1 -or $rows[0].state -ne 'duplicate' -or (Address-Add $assignment) -ne 6) { throw 'Missing duplicate address diagnostic' }
} finally {
    if (Get-NetIPAddress -InterfaceIndex $index -IPAddress $peer.ipv6 -ErrorAction SilentlyContinue) {
        $null = Read-Nesh @('addr','delete',$assignment,'--dev',$dev)
    }
}
Write-Output 'Verified native IPv6 DAD duplicate state, diagnostic and exact deletion'

# Exercise a test-device lookup while the existing default remains preferred.
# The optional default-route test requires a separate default route for each family.
if ($peer.check_secondary_defaults) {
    function Selected-Route([string]$Address,[uint32]$InterfaceIndex=0) {
        $opts = @{RemoteIPAddress=$Address;ErrorAction='Stop'}
        if ($InterfaceIndex) { $opts.InterfaceIndex=$InterfaceIndex }
        $rows = @(Find-NetRoute @opts | Where-Object { $_.PSObject.Properties['NextHop'] })
        if ($rows.Count -ne 1) { throw 'Expected one best native route' }
        return $rows[0]
    }
    function Route-Identity($Row) { return "$($Row.InterfaceIndex) $($Row.NextHop) $($Row.DestinationPrefix) $($Row.RouteMetric)" }
    foreach ($family in @('IPv4','IPv6')) {
        if ($family -eq 'IPv4') { $prefix='0.0.0.0/0'; $destination='203.0.113.189'; $gateway=$peer.ipv4 }
        else { $prefix='::/0'; $destination='2001:db8:ffff:189::1'; $gateway=$peer.ipv6 }
        $baseline = Selected-Route $destination
        $metric = (Get-NetIPInterface -AddressFamily $family -InterfaceIndex $baseline.InterfaceIndex).InterfaceMetric
        if ($baseline.DestinationPrefix -ne $prefix -or $baseline.InterfaceIndex -eq $index -or
            [uint64]$baseline.RouteMetric + [uint64]$metric -ge 30000) { throw 'Expected a preferred independent management default' }
        $before = Route-Identity $baseline
        try {
            $r = Read-Nesh @('rt','add',$prefix,'--via',$gateway,'--dev',$dev,'--metric','60000')
            if (!$r.verified) { throw 'Secondary default was not verified' }
            $constrained = Selected-Route $destination $index
            if ($constrained.NextHop -ne $gateway -or $constrained.RouteMetric -ne 60000) { throw 'Incorrect native constrained lookup' }
            $read = Read-Nesh @('rt','get',$destination,'--dev',$dev)
            if ($read.selected_hop.via.address -ne $gateway) { throw 'Incorrect constrained nesh lookup' }
            if ((Route-Identity (Selected-Route $destination)) -ne $before) { throw 'Ordinary route selection changed' }
            $r = Read-Nesh @('rt','replace',$prefix,'--via',$gateway,'--dev',$dev,'--metric','60001')
            if (!$r.verified -or (Selected-Route $destination $index).RouteMetric -ne 60001) { throw 'Incorrect default replacement metric' }
            $r = Read-Nesh @('rt','delete',$prefix,'--via',$gateway,'--dev',$dev,'--metric','60001')
            if (!$r.verified -or (Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $index -DestinationPrefix $prefix -ErrorAction SilentlyContinue)) {
                throw 'Test default survived deletion'
            }
        } finally {
            Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $index -DestinationPrefix $prefix -ErrorAction SilentlyContinue |
                Where-Object { $_.NextHop -eq $gateway -and $_.RouteMetric -in @(60000,60001) } | Remove-NetRoute -Confirm:$false
        }
        if ((Route-Identity (Selected-Route $destination)) -ne $before) { throw 'Default baseline changed after cleanup' }
        Write-Output "Verified $family private-adapter default add, constrained lookup, replacement, deletion and ordinary default preservation"
    }
}
