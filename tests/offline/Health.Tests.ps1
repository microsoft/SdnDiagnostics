# Health.Tests.ps1
#
# These tests exercise the production health functions in SdnDiag.Health directly rather than
# re-implementing their logic against the fixtures.
#
# - Test-SdnResourceProvisioningState / Test-SdnResourceConfigurationState call Get-SdnResource
#   (SdnDiag.NetworkController). We mock the REST layer (Invoke-RestMethodWithRetry) inside
#   SdnDiag.NetworkController so the real Get-SdnResource and health evaluation logic run against
#   controlled resource fixtures.
# - Test-VfpDuplicateMacAddress / Test-VMNetAdapterDuplicateMacAddress are invoked inside
#   InModuleScope SdnDiag.Health with their server-side data providers (Get-SdnVfpVmSwitchPort /
#   Get-SdnVMNetworkAdapter) and Confirm-IsServer mocked.

Describe 'Health - Test-SdnResourceProvisioningState' {
    It "Returns PASS with resource details when provisioningState is Succeeded" {
        Mock -ModuleName SdnDiag.NetworkController Invoke-RestMethodWithRetry {
            [PSCustomObject]@{ resourceRef = '/servers/DVLAB-S1-N01'; properties = [PSCustomObject]@{ provisioningState = 'Succeeded' } }
        }
        InModuleScope SdnDiag.Health {
            $result = Test-SdnResourceProvisioningState -Resource Servers -ResourceId 'DVLAB-S1-N01' -NcUri 'https://dvlab-nc.dvlab.contoso.local'
            $result.Result | Should -Be 'PASS'
            $result.Properties.provisioningState | Should -Be 'Succeeded'
            $result.Properties.resourceRef | Should -Be '/servers/DVLAB-S1-N01'
            $result.Remediation | Should -BeNullOrEmpty
        }
    }

    It "Returns FAIL with remediation when provisioningState is Failed" {
        Mock -ModuleName SdnDiag.NetworkController Invoke-RestMethodWithRetry {
            [PSCustomObject]@{ resourceRef = '/servers/DVLAB-S1-N04'; properties = [PSCustomObject]@{ provisioningState = 'Failed' } }
        }
        InModuleScope SdnDiag.Health {
            $result = Test-SdnResourceProvisioningState -Resource Servers -ResourceId 'DVLAB-S1-N04' -NcUri 'https://dvlab-nc.dvlab.contoso.local' -ErrorVariable testErrors
            $result.Result | Should -Be 'FAIL'
            $result.Properties.provisioningState | Should -Be 'Failed'
            $result.Remediation | Should -Not -BeNullOrEmpty
            ($result.Remediation -join '') | Should -BeLike '*DVLAB-S1-N04*'
            $testErrors | Should -BeNullOrEmpty
        }
    }

    It "Returns WARNING with remediation when provisioningState is Updating" {
        Mock -ModuleName SdnDiag.NetworkController Invoke-RestMethodWithRetry {
            [PSCustomObject]@{ resourceRef = '/servers/DVLAB-S1-N02'; properties = [PSCustomObject]@{ provisioningState = 'Updating' } }
        }
        InModuleScope SdnDiag.Health {
            $result = Test-SdnResourceProvisioningState -Resource Servers -ResourceId 'DVLAB-S1-N02' -NcUri 'https://dvlab-nc.dvlab.contoso.local'
            $result.Result | Should -Be 'WARNING'
            $result.Remediation | Should -Not -BeNullOrEmpty
        }
    }
}

Describe 'Health - Test-SdnResourceConfigurationState' {
    It "Returns PASS when configurationState status is Success" {
        Mock -ModuleName SdnDiag.NetworkController Invoke-RestMethodWithRetry {
            [PSCustomObject]@{
                resourceRef = '/servers/DVLAB-S1-N01'
                properties  = [PSCustomObject]@{
                    provisioningState  = 'Succeeded'
                    configurationState = [PSCustomObject]@{
                        status       = 'Success'
                        detailedInfo = @([PSCustomObject]@{ code = 'Success'; message = 'ok'; source = 'server' })
                    }
                }
            }
        }
        InModuleScope SdnDiag.Health {
            $result = Test-SdnResourceConfigurationState -Resource Servers -ResourceId 'DVLAB-S1-N01' -NcUri 'https://dvlab-nc.dvlab.contoso.local'
            $result.Result | Should -Be 'PASS'
            $result.Properties.resourceRef | Should -Be '/servers/DVLAB-S1-N01'
            $result.Remediation | Should -BeNullOrEmpty
        }
    }

    It "Returns FAIL with remediation when configurationState status is Failure" {
        Mock -ModuleName SdnDiag.NetworkController Invoke-RestMethodWithRetry {
            [PSCustomObject]@{
                resourceRef = '/servers/DVLAB-S1-N04'
                properties  = [PSCustomObject]@{
                    provisioningState  = 'Succeeded'
                    configurationState = [PSCustomObject]@{
                        status       = 'Failure'
                        detailedInfo = @([PSCustomObject]@{ code = 'PolicyConfigurationFailure'; message = 'policy failed'; source = 'server' })
                    }
                }
            }
        }
        InModuleScope SdnDiag.Health {
            $result = Test-SdnResourceConfigurationState -Resource Servers -ResourceId 'DVLAB-S1-N04' -NcUri 'https://dvlab-nc.dvlab.contoso.local'
            $result.Result | Should -Be 'FAIL'
            $result.Properties.configurationState.status | Should -Be 'Failure'
            $result.Remediation | Should -Not -BeNullOrEmpty
        }
    }

    It "Returns WARNING when configurationState status is Warning" {
        Mock -ModuleName SdnDiag.NetworkController Invoke-RestMethodWithRetry {
            [PSCustomObject]@{
                resourceRef = '/servers/DVLAB-S1-N03'
                properties  = [PSCustomObject]@{
                    provisioningState  = 'Succeeded'
                    configurationState = [PSCustomObject]@{ status = 'Warning'; detailedInfo = @() }
                }
            }
        }
        InModuleScope SdnDiag.Health {
            $result = Test-SdnResourceConfigurationState -Resource Servers -ResourceId 'DVLAB-S1-N03' -NcUri 'https://dvlab-nc.dvlab.contoso.local'
            $result.Result | Should -Be 'WARNING'
        }
    }

    It "Skips configuration check (returns PASS) when provisioningState is not Succeeded" {
        Mock -ModuleName SdnDiag.NetworkController Invoke-RestMethodWithRetry {
            [PSCustomObject]@{
                resourceRef = '/servers/DVLAB-S1-N04'
                properties  = [PSCustomObject]@{
                    provisioningState  = 'Failed'
                    configurationState = [PSCustomObject]@{ status = 'Failure'; detailedInfo = @() }
                }
            }
        }
        InModuleScope SdnDiag.Health {
            $result = Test-SdnResourceConfigurationState -Resource Servers -ResourceId 'DVLAB-S1-N04' -NcUri 'https://dvlab-nc.dvlab.contoso.local'
            # configuration state is not evaluated when provisioningState is not Succeeded
            $result.Result | Should -Be 'PASS'
            $result.Remediation | Should -BeNullOrEmpty
        }
    }
}

Describe 'Health - Test-SdnCertificateMultiple' {
    It "Keeps the most recently issued certificate instead of the certificate that expires last" {
        InModuleScope SdnDiag.Health {
            $originalRole = $Global:SdnDiagnostics.Config.Role
            $Global:SdnDiagnostics.Config.Role = 'Server'

            try {
                Mock Get-SdnServerCertificate {
                    @(
                        [PSCustomObject]@{
                            Thumbprint  = 'OLDER-ISSUED'
                            Subject     = 'CN=DVLAB-SDN'
                            FriendlyName = 'Older issued'
                            Issuer      = 'CN=DVLAB-CA'
                            NotBefore   = [datetime]'2025-01-01'
                            NotAfter    = [datetime]'2028-01-01'
                        }

                        [PSCustomObject]@{
                            Thumbprint  = 'NEWER-ISSUED'
                            Subject     = 'CN=DVLAB-SDN'
                            FriendlyName = 'Newer issued'
                            Issuer      = 'CN=DVLAB-CA'
                            NotBefore   = [datetime]'2026-01-01'
                            NotAfter    = [datetime]'2027-01-01'
                        }
                    )
                }

                $result = Test-SdnCertificateMultiple

                $result.Result | Should -Be 'WARNING'
                @($result.Properties).Count | Should -Be 1
                $result.Properties.Thumbprint | Should -Be 'OLDER-ISSUED'
            }
            finally {
                $Global:SdnDiagnostics.Config.Role = $originalRole
            }
        }
    }

    It "Keeps the most recently issued Azure Stack certificate when that issuer is present" {
        InModuleScope SdnDiag.Health {
            $originalRole = $Global:SdnDiagnostics.Config.Role
            $Global:SdnDiagnostics.Config.Role = 'Server'

            try {
                Mock Get-SdnServerCertificate {
                    @(
                        [PSCustomObject]@{
                            Thumbprint  = 'OLDER-AZURE-STACK'
                            Subject     = 'CN=DVLAB-SDN'
                            FriendlyName = 'Older Azure Stack'
                            Issuer      = 'CN=AzureStackCertificationAuthority'
                            NotBefore   = [datetime]'2025-01-01'
                            NotAfter    = [datetime]'2028-01-01'
                        }
                        [PSCustomObject]@{
                            Thumbprint  = 'NEWER-AZURE-STACK'
                            Subject     = 'CN=DVLAB-SDN'
                            FriendlyName = 'Newer Azure Stack'
                            Issuer      = 'CN=AzureStackCertificationAuthority'
                            NotBefore   = [datetime]'2026-01-01'
                            NotAfter    = [datetime]'2027-01-01'
                        }
                        [PSCustomObject]@{
                            Thumbprint  = 'NEWEST-OTHER-ISSUER'
                            Subject     = 'CN=DVLAB-SDN'
                            FriendlyName = 'Newest other issuer'
                            Issuer      = 'CN=DVLAB-CA'
                            NotBefore   = [datetime]'2026-06-01'
                            NotAfter    = [datetime]'2029-01-01'
                        }
                    )
                }

                $result = Test-SdnCertificateMultiple

                $result.Result | Should -Be 'WARNING'
                @($result.Properties.Thumbprint) | Should -Contain 'OLDER-AZURE-STACK'
                @($result.Properties.Thumbprint) | Should -Contain 'NEWEST-OTHER-ISSUER'
                @($result.Properties.Thumbprint) | Should -Not -Contain 'NEWER-AZURE-STACK'
            }
            finally {
                $Global:SdnDiagnostics.Config.Role = $originalRole
            }
        }
    }
}

Describe 'Health - Test-VfpDuplicateMacAddress' {
    It "Returns FAIL and reports the duplicate MAC when VFP ports share a MAC address" {
        InModuleScope SdnDiag.Health {
            Mock Confirm-IsServer {}
            Mock Get-SdnVfpVmSwitchPort {
                @(
                    [PSCustomObject]@{ MacAddress = '00-11-22-33-44-55'; PortName = 'Port1'; PortState = 'Active'; NicName = 'Nic1'; VMName = 'VM1' }
                    [PSCustomObject]@{ MacAddress = '00-11-22-33-44-55'; PortName = 'Port2'; PortState = 'Active'; NicName = 'Nic2'; VMName = 'VM2' }
                    [PSCustomObject]@{ MacAddress = 'AA-BB-CC-DD-EE-FF'; PortName = 'Port3'; PortState = 'Active'; NicName = 'Nic3'; VMName = 'VM3' }
                )
            }
            $result = Test-VfpDuplicateMacAddress
            $result.Result | Should -Be 'FAIL'
            @($result.Properties).Count | Should -Be 2
            ($result.Remediation -join '') | Should -BeLike '*00-11-22-33-44-55*'
        }
    }

    It "Returns PASS when all VFP MAC addresses are unique" {
        InModuleScope SdnDiag.Health {
            Mock Confirm-IsServer {}
            Mock Get-SdnVfpVmSwitchPort {
                @(
                    [PSCustomObject]@{ MacAddress = '00-11-22-33-44-55'; PortName = 'Port1'; PortState = 'Active'; NicName = 'Nic1'; VMName = 'VM1' }
                    [PSCustomObject]@{ MacAddress = 'AA-BB-CC-DD-EE-FF'; PortName = 'Port2'; PortState = 'Active'; NicName = 'Nic2'; VMName = 'VM2' }
                )
            }
            $result = Test-VfpDuplicateMacAddress
            $result.Result | Should -Be 'PASS'
            $result.Remediation | Should -BeNullOrEmpty
        }
    }

    It "Excludes null and zero MAC addresses from duplicate detection" {
        InModuleScope SdnDiag.Health {
            Mock Confirm-IsServer {}
            Mock Get-SdnVfpVmSwitchPort {
                @(
                    [PSCustomObject]@{ MacAddress = '00-00-00-00-00-00'; PortName = 'Port1'; PortState = 'Active'; NicName = 'Nic1'; VMName = 'VM1' }
                    [PSCustomObject]@{ MacAddress = '00-00-00-00-00-00'; PortName = 'Port2'; PortState = 'Active'; NicName = 'Nic2'; VMName = 'VM2' }
                    [PSCustomObject]@{ MacAddress = $null; PortName = 'Port3'; PortState = 'Active'; NicName = 'Nic3'; VMName = 'VM3' }
                    [PSCustomObject]@{ MacAddress = $null; PortName = 'Port4'; PortState = 'Active'; NicName = 'Nic4'; VMName = 'VM4' }
                    [PSCustomObject]@{ MacAddress = 'AA-BB-CC-DD-EE-FF'; PortName = 'Port5'; PortState = 'Active'; NicName = 'Nic5'; VMName = 'VM5' }
                )
            }
            $result = Test-VfpDuplicateMacAddress
            $result.Result | Should -Be 'PASS'
        }
    }
}

Describe 'Health - Test-VMNetAdapterDuplicateMacAddress' {
    It "Returns FAIL and reports the duplicate MAC when VM network adapters share a MAC address" {
        InModuleScope SdnDiag.Health {
            Mock Confirm-IsServer {}
            Mock Get-SdnVMNetworkAdapter {
                @(
                    [PSCustomObject]@{ MacAddress = '001122334455'; VMName = 'VM1'; Name = 'NetAdapter1'; Status = 'Ok' }
                    [PSCustomObject]@{ MacAddress = '001122334455'; VMName = 'VM2'; Name = 'NetAdapter2'; Status = 'Ok' }
                    [PSCustomObject]@{ MacAddress = 'AABBCCDDEEFF'; VMName = 'VM3'; Name = 'NetAdapter3'; Status = 'Ok' }
                )
            }
            $result = Test-VMNetAdapterDuplicateMacAddress
            $result.Result | Should -Be 'FAIL'
            @($result.Properties).Count | Should -Be 2
            ($result.Remediation -join '') | Should -BeLike '*001122334455*'
        }
    }
}

Describe 'Health - Gateway peer next-hop ARP' {
        It "Selects the longest matching IPv4 route without depending on input order" {
            InModuleScope SdnDiag.Health {
                $routes = @(
                    [PSCustomObject]@{ DestinationPrefix = '0.0.0.0/0'; NextHop = '192.0.2.1'; InterfaceIndex = 10; CompartmentId = 4; RouteMetric = 1; State = 'Alive' }
                    [PSCustomObject]@{ DestinationPrefix = '10.20.30.0/24'; NextHop = '192.0.2.2'; InterfaceIndex = 11; CompartmentId = 4; RouteMetric = 50; State = 'Alive' }
                    [PSCustomObject]@{ DestinationPrefix = '10.20.30.44/32'; NextHop = '192.0.2.3'; InterfaceIndex = 12; CompartmentId = 4; RouteMetric = 500; State = 'Alive' }
                )
                $interfaces = @(
                    [PSCustomObject]@{ InterfaceIndex = 10; CompartmentId = 4; AddressFamily = 'IPv4'; InterfaceMetric = 1; ConnectionState = 'Connected' }
                    [PSCustomObject]@{ InterfaceIndex = 11; CompartmentId = 4; AddressFamily = 'IPv4'; InterfaceMetric = 10; ConnectionState = 'Connected' }
                    [PSCustomObject]@{ InterfaceIndex = 12; CompartmentId = 4; AddressFamily = 'IPv4'; InterfaceMetric = 100; ConnectionState = 'Connected' }
                )

                $result = Select-SdnGatewayIPv4Route -PeerIPAddress '10.20.30.44' -CompartmentId 4 -Routes $routes -IPInterfaces $interfaces
                $result.Status | Should -Be 'Selected'
                $result.SelectedRoute.DestinationPrefix | Should -Be '10.20.30.44/32'
                $result.SelectedRoute.NextHop | Should -Be '192.0.2.3'
            }
        }

        It "Distinguishes an empty route inventory from an unavailable route-interface association" {
            InModuleScope SdnDiag.Health {
                $emptyResult = Select-SdnGatewayIPv4Route -PeerIPAddress '10.20.30.44' -CompartmentId 4 `
                    -Routes @() -IPInterfaces @()
                $emptyResult.Status | Should -Be 'RouteMissing'

                $route = [PSCustomObject]@{
                    DestinationPrefix = '10.20.30.0/24'
                    NextHop = '192.0.2.1'
                    InterfaceIndex = 10
                    CompartmentId = 4
                    RouteMetric = 5
                    State = 'Alive'
                }
                $unassociatedResult = Select-SdnGatewayIPv4Route -PeerIPAddress '10.20.30.44' -CompartmentId 4 `
                    -Routes @($route) -IPInterfaces @()
                $unassociatedResult.Status | Should -Be 'Unknown'
                $unassociatedResult.ReasonCode | Should -Be 'RouteInterfaceAssociationUnavailable'
            }
        }

        It "Reports equally preferred route paths as ambiguous" {
            InModuleScope SdnDiag.Health {
                $routes = @(
                    [PSCustomObject]@{ DestinationPrefix = '10.20.30.0/24'; NextHop = '192.0.2.1'; InterfaceIndex = 10; CompartmentId = 4; RouteMetric = 5; State = 'Alive' }
                    [PSCustomObject]@{ DestinationPrefix = '10.20.30.0/24'; NextHop = '192.0.2.2'; InterfaceIndex = 11; CompartmentId = 4; RouteMetric = 5; State = 'Alive' }
                )
                $interfaces = @(
                    [PSCustomObject]@{ InterfaceIndex = 10; CompartmentId = 4; AddressFamily = 'IPv4'; InterfaceMetric = 10; ConnectionState = 'Connected' }
                    [PSCustomObject]@{ InterfaceIndex = 11; CompartmentId = 4; AddressFamily = 'IPv4'; InterfaceMetric = 10; ConnectionState = 'Connected' }
                )

                $result = Select-SdnGatewayIPv4Route -PeerIPAddress '10.20.30.44' -CompartmentId 4 -Routes $routes -IPInterfaces $interfaces
                $result.Status | Should -Be 'Ambiguous'
                $result.CandidatePaths.Count | Should -Be 2
            }
        }

        It "Falls back to a usable shorter prefix and stays unknown when an unassociated route could win" {
            InModuleScope SdnDiag.Health {
                $broadRoute = [PSCustomObject]@{ DestinationPrefix = '10.20.30.0/24'; NextHop = '192.0.2.1'; InterfaceIndex = 10; CompartmentId = 4; RouteMetric = 5; State = 'Alive' }
                $hostRoute = [PSCustomObject]@{ DestinationPrefix = '10.20.30.44/32'; NextHop = '192.0.2.3'; InterfaceIndex = 12; CompartmentId = 4; RouteMetric = 1; State = 'Alive' }
                $usableInterface = [PSCustomObject]@{ InterfaceIndex = 10; CompartmentId = 4; AddressFamily = 'IPv4'; InterfaceMetric = 10; ConnectionState = 'Connected' }
                $disconnectedInterface = [PSCustomObject]@{ InterfaceIndex = 12; CompartmentId = 4; AddressFamily = 'IPv4'; InterfaceMetric = 1; ConnectionState = 'Disconnected' }

                $fallback = Select-SdnGatewayIPv4Route -PeerIPAddress '10.20.30.44' -CompartmentId 4 `
                    -Routes @($hostRoute, $broadRoute) -IPInterfaces @($usableInterface, $disconnectedInterface)
                $fallback.Status | Should -Be 'Selected'
                $fallback.SelectedRoute.DestinationPrefix | Should -Be '10.20.30.0/24'

                $longerUnassociated = Select-SdnGatewayIPv4Route -PeerIPAddress '10.20.30.44' -CompartmentId 4 `
                    -Routes @($hostRoute, $broadRoute) -IPInterfaces @($usableInterface)
                $longerUnassociated.Status | Should -Be 'Unknown'
                $longerUnassociated.ReasonCode | Should -Be 'RouteInterfaceAssociationUnavailable'

                $tyingRoute = [PSCustomObject]@{ DestinationPrefix = '10.20.30.0/24'; NextHop = '192.0.2.4'; InterfaceIndex = 13; CompartmentId = 4; RouteMetric = 15; State = 'Alive' }
                $tie = Select-SdnGatewayIPv4Route -PeerIPAddress '10.20.30.44' -CompartmentId 4 `
                    -Routes @($broadRoute, $tyingRoute) -IPInterfaces @($usableInterface)
                $tie.Status | Should -Be 'Unknown'
                $tie.ReasonCode | Should -Be 'RouteInterfaceAssociationUnavailable'

                $tyingRoute.RouteMetric = 16
                $cannotWin = Select-SdnGatewayIPv4Route -PeerIPAddress '10.20.30.44' -CompartmentId 4 `
                    -Routes @($broadRoute, $tyingRoute) -IPInterfaces @($usableInterface)
                $cannotWin.Status | Should -Be 'Selected'
                $cannotWin.SelectedRoute.NextHop | Should -Be '192.0.2.1'

                $hostRoute.State = 'Dead'
                $deadUnassociated = Select-SdnGatewayIPv4Route -PeerIPAddress '10.20.30.44' -CompartmentId 4 `
                    -Routes @($hostRoute, $broadRoute) -IPInterfaces @($usableInterface)
                $deadUnassociated.Status | Should -Be 'Selected'
                $deadUnassociated.SelectedRoute.DestinationPrefix | Should -Be '10.20.30.0/24'

                $disconnectedBroadInterface = [PSCustomObject]@{ InterfaceIndex = 10; CompartmentId = 4; AddressFamily = 'IPv4'; InterfaceMetric = 10; ConnectionState = 'Disconnected' }
                $noUsable = Select-SdnGatewayIPv4Route -PeerIPAddress '10.20.30.44' -CompartmentId 4 `
                    -Routes @($broadRoute) -IPInterfaces @($disconnectedBroadInterface)
                $noUsable.Status | Should -Be 'Unknown'
                $noUsable.ReasonCode | Should -Be 'NoUsableRoute'
            }
        }

        It "Fails only after repeated unresolved observations for the selected off-link next hop" {
            InModuleScope SdnDiag.Health {
                function Get-RemoteAccessRoutingDomain { [CmdletBinding()] param() }
                function Get-NetCompartment { [CmdletBinding()] param() }
                function Get-BgpPeer { [CmdletBinding()] param([switch]$AllRoutingDomains, [string]$RoutingDomain) }
                function Get-NetIPAddress {
                    [CmdletBinding()]
                    param([string]$IPAddress, [object]$AssociatedIPInterface, [string]$AddressFamily, [switch]$IncludeAllCompartments)
                }
                function Get-NetIPInterface {
                    [CmdletBinding()]
                    param([object]$AssociatedIPAddress, [object]$AssociatedRoute, [string]$AddressFamily, [int]$CompartmentId, [switch]$IncludeAllCompartments)
                }
                function Get-NetRoute {
                    [CmdletBinding()]
                    param([string]$AddressFamily, [int]$CompartmentId, [string]$PolicyStore)
                }
                function Get-NetAdapter {
                    [CmdletBinding()]
                    param([int]$InterfaceIndex, [switch]$IncludeHidden)
                }
                function Get-NetNeighbor {
                    [CmdletBinding()]
                    param([object]$AssociatedIPInterface, [switch]$IncludeAllCompartments, [string]$AddressFamily)
                }

                $Global:PesterGatewayNeighborState = 'Unreachable'
                $Global:PesterGatewayNextHop = '192.0.2.1'
                $Global:PesterGatewayProtocolIFType = 4096
                $Global:PesterGatewayMediaType = '802.3'
                $Global:PesterGatewayNeighborDiscoverySupported = $true
                $Global:PesterGatewayDomainStatus = 'Enabled'
                $Global:PesterGatewayPeerCount = 1
                $Global:PesterGatewayNeighborReadCount = 0
                $Global:PesterGatewayNeighborStateSequence = $null
                $Global:PesterGatewayRouteReadCount = 0
                $Global:PesterGatewayRouteChangeAfter = 0
                $Global:PesterGatewayRouteMissingAfter = $null
                $Global:PesterGatewayInterfaceInventoryReadCount = 0
                $Global:PesterGatewaySleepCount = 0
                $Global:PesterGatewayRefreshMode = $null
                $Global:PesterGatewayDomainReadCount = 0
                $Global:PesterGatewayRefreshedDomainStatus = $null
                Mock Start-Sleep { $Global:PesterGatewaySleepCount++ }
                Mock Get-Command {
                    if ($Name -eq 'Get-BgpPeer') {
                        return [PSCustomObject]@{ Parameters = @{ AllRoutingDomains = $true } }
                    }
                    return $null
                }
                Mock Get-RemoteAccessRoutingDomain {
                    $Global:PesterGatewayDomainReadCount++
                    $status = if ($Global:PesterGatewayDomainReadCount -gt 1 -and $Global:PesterGatewayRefreshedDomainStatus) { $Global:PesterGatewayRefreshedDomainStatus } else { $Global:PesterGatewayDomainStatus }
                    [PSCustomObject]@{ RoutingDomain = 'tenant-a'; RoutingDomainID = '11111111-1111-1111-1111-111111111111'; RoutingStatus = $status }
                }
                Mock Get-NetCompartment {
                    [PSCustomObject]@{ CompartmentId = 4; CompartmentGuid = '{11111111-1111-1111-1111-111111111111}'; CompartmentDescription = 'tenant-a' }
                }
                Mock Get-BgpPeer {
                    if ($PesterBoundParameters.ContainsKey('RoutingDomain') -and $Global:PesterGatewayRefreshMode) {
                        switch ($Global:PesterGatewayRefreshMode) {
                            'Error' { throw 'BGP provider unavailable' }
                            'Missing' { return }
                        }
                    }
                    $connectivity = if ($PesterBoundParameters.ContainsKey('RoutingDomain') -and $Global:PesterGatewayRefreshMode -eq 'Connected') { 'Connected' } else { 'Disconnected' }
                    1..$Global:PesterGatewayPeerCount | ForEach-Object {
                        [PSCustomObject]@{
                            RoutingDomain = 'tenant-a'
                            PeerName = "peer-$_"
                            PeerIPAddress = "10.20.30.$(43 + $_)"
                            LocalIPAddress = '10.20.30.1'
                            ConnectivityStatus = $connectivity
                            OperationMode = 'Active'
                        }
                    }
                }
                Mock Get-NetIPAddress {
                    if ($PesterBoundParameters.ContainsKey('IPAddress')) {
                        return [PSCustomObject]@{ IPAddress = '10.20.30.1'; InterfaceIndex = 5 }
                    }
                    return [PSCustomObject]@{ IPAddress = '192.0.2.10'; InterfaceIndex = 10 }
                }
                Mock Get-NetIPInterface {
                    if ($PesterBoundParameters.ContainsKey('AssociatedIPAddress')) {
                        return [PSCustomObject]@{ CompartmentId = 4; InterfaceIndex = 5; InterfaceAlias = 'BGP-Source'; AddressFamily = 'IPv4'; InterfaceMetric = 10; ConnectionState = 'Connected'; ProtocolIFType = 4096; NeighborDiscoverySupported = $true }
                    }
                    if ($PesterBoundParameters.ContainsKey('AssociatedRoute')) {
                        return [PSCustomObject]@{ CompartmentId = 4; InterfaceIndex = 10; InterfaceAlias = 'DVLAB-GW-Uplink'; AddressFamily = 'IPv4'; InterfaceMetric = 10; ConnectionState = 'Connected'; ProtocolIFType = $Global:PesterGatewayProtocolIFType; NeighborDiscoverySupported = $Global:PesterGatewayNeighborDiscoverySupported }
                    }
                    $Global:PesterGatewayInterfaceInventoryReadCount++
                    return [PSCustomObject]@{ CompartmentId = 4; InterfaceIndex = 10; AddressFamily = 'IPv4'; InterfaceMetric = 10; ConnectionState = 'Connected'; ProtocolIFType = 4096; NeighborDiscoverySupported = $true }
                }
                Mock Get-NetAdapter {
                    [PSCustomObject]@{ InterfaceIndex = 10; MediaType = $Global:PesterGatewayMediaType }
                }
                Mock Get-NetRoute {
                    $Global:PesterGatewayRouteReadCount++
                    if ($null -ne $Global:PesterGatewayRouteMissingAfter -and $Global:PesterGatewayRouteReadCount -gt $Global:PesterGatewayRouteMissingAfter) { return }
                    [PSCustomObject]@{ DestinationPrefix = '10.20.30.0/24'; NextHop = $Global:PesterGatewayNextHop; InterfaceIndex = 10; CompartmentId = 4; RouteMetric = 5; State = 'Alive' }
                    if ($Global:PesterGatewayRouteChangeAfter -gt 0 -and $Global:PesterGatewayRouteReadCount -gt $Global:PesterGatewayRouteChangeAfter) {
                        [PSCustomObject]@{ DestinationPrefix = '10.20.30.45/32'; NextHop = '192.0.2.2'; InterfaceIndex = 10; CompartmentId = 4; RouteMetric = 5; State = 'Alive' }
                    }
                }
                Mock Get-NetNeighbor {
                    if ($Global:PesterGatewayNeighborState) {
                        $Global:PesterGatewayNeighborReadCount++
                        $neighborAddress = if ($Global:PesterGatewayNextHop -eq '0.0.0.0') { '10.20.30.44' } else { $Global:PesterGatewayNextHop }
                        $state = if ($Global:PesterGatewayNeighborStateSequence) {
                            $Global:PesterGatewayNeighborStateSequence[[math]::Min($Global:PesterGatewayNeighborReadCount, $Global:PesterGatewayNeighborStateSequence.Count) - 1]
                        }
                        else { $Global:PesterGatewayNeighborState }
                        [PSCustomObject]@{ IPAddress = $neighborAddress; State = $state; LinkLayerAddress = '00:11:22:33:44:55' }
                    }
                }

                $result = Test-SdnGatewayPeerNextHopArp -SampleCount 3 -SampleIntervalSeconds 0 -SettlingPeriodSeconds 0
                $result.Result | Should -Be 'FAIL'
                $result.Properties[0].NeighborTargetIPAddress | Should -Be '192.0.2.1'
                $result.Properties[0].NeighborTargetKind | Should -Be 'L3NextHop'
                $result.Properties[0].SampleHistoryUtc.Count | Should -Be 3
                $result.Properties[0].ReasonCode | Should -Be 'PersistentUnresolvedNextHop'
                $result.Properties[0].EgressSourceAddresses | Should -Contain '192.0.2.10'
                $result.Properties[0].BgpLocalInterfaceIndex | Should -Be 5
                $result.Properties[0].PeerConnectivityStatusAtVerdict | Should -Be 'Disconnected'
                $result.Properties[0].RoutingStatusAtVerdict | Should -Be 'Enabled'

                # Peer and domain state are refreshed before FAIL; changed or unavailable state is not a persistent failure.
                $refreshCases = @(
                    @{ Mode = 'Connected'; DomainStatus = $null; Result = 'WARNING'; Reason = 'UnresolvedNeighborPeerReportedConnected' }
                    @{ Mode = 'Missing'; DomainStatus = $null; Result = 'UNKNOWN'; Reason = 'PeerStateChangedOrUnavailable' }
                    @{ Mode = 'Error'; DomainStatus = $null; Result = 'UNKNOWN'; Reason = 'PeerStateRefreshFailed' }
                    @{ Mode = $null; DomainStatus = 'Disabled'; Result = 'UNKNOWN'; Reason = 'PeerOrDomainStateChangedDuringSampling' }
                )
                foreach ($case in $refreshCases) {
                    $Global:PesterGatewayRefreshMode = $case.Mode
                    $Global:PesterGatewayRefreshedDomainStatus = $case.DomainStatus
                    $Global:PesterGatewayDomainReadCount = 0
                    $refreshResult = Test-SdnGatewayPeerNextHopArp -SampleCount 3 -SampleIntervalSeconds 0 -SettlingPeriodSeconds 0 -ErrorAction SilentlyContinue
                    $refreshResult.Properties[0].Result | Should -Be $case.Result
                    $refreshResult.Properties[0].ReasonCode | Should -Be $case.Reason
                    $refreshResult.Properties[0].SampleHistoryUtc.Count | Should -Be 3
                    $refreshResult.Properties[0].PeerConnectivityStatus | Should -Be 'Disconnected'
                }
                $Global:PesterGatewayRefreshMode = $null
                $Global:PesterGatewayRefreshedDomainStatus = $null

                # Two peers share one next hop that recovers between rounds; both see the same fresh observation.
                $Global:PesterGatewayPeerCount = 2
                $Global:PesterGatewayNeighborReadCount = 0
                $Global:PesterGatewayRouteReadCount = 0
                $Global:PesterGatewayInterfaceInventoryReadCount = 0
                $Global:PesterGatewaySleepCount = 0
                $Global:PesterGatewayNeighborStateSequence = @('Unreachable', 'Reachable', 'Reachable')
                $recoveryResult = Test-SdnGatewayPeerNextHopArp -SampleCount 3 -SampleIntervalSeconds 1 -SettlingPeriodSeconds 1
                $Global:PesterGatewaySleepCount | Should -Be 3
                $Global:PesterGatewayNeighborReadCount | Should -Be 3
                # Route and interface inventories are read once per compartment per round, not once per peer.
                $Global:PesterGatewayRouteReadCount | Should -Be 3
                $Global:PesterGatewayInterfaceInventoryReadCount | Should -Be 3
                foreach ($peerResult in $recoveryResult.Properties) {
                    $peerResult.Result | Should -Be 'WARNING'
                    $peerResult.ReasonCode | Should -Be 'TransientOrMixedUnresolvedNeighbor'
                    @($peerResult.SampleHistoryUtc.State) | Should -Be @('Unreachable', 'Reachable', 'Reachable')
                }
                [object]::ReferenceEquals($recoveryResult.Properties[0].SampleHistoryUtc[1], $recoveryResult.Properties[1].SampleHistoryUtc[1]) | Should -BeTrue
                $Global:PesterGatewayNeighborStateSequence = $null

                # A route change for one peer ends only that peer's sampling; the other keeps its own history and verdict.
                $Global:PesterGatewayNeighborReadCount = 0
                $Global:PesterGatewayRouteReadCount = 0
                $Global:PesterGatewayRouteChangeAfter = 1
                $routeChangeResult = Test-SdnGatewayPeerNextHopArp -SampleCount 3 -SampleIntervalSeconds 0 -SettlingPeriodSeconds 0
                $routeChangeResult.Properties[0].Result | Should -Be 'FAIL'
                $routeChangeResult.Properties[0].ReasonCode | Should -Be 'PersistentUnresolvedNextHop'
                $routeChangeResult.Properties[0].SampleHistoryUtc.Count | Should -Be 3
                $routeChangeResult.Properties[1].Result | Should -Be 'UNKNOWN'
                $routeChangeResult.Properties[1].ReasonCode | Should -Be 'AssociationChangedDuringSampling'
                $routeChangeResult.Properties[1].SampleHistoryUtc.Count | Should -Be 1
                $Global:PesterGatewayRouteReadCount | Should -Be 3
                $Global:PesterGatewayNeighborReadCount | Should -Be 3
                $Global:PesterGatewayRouteChangeAfter = 0

                # A route that disappears after samples were recorded is a changed association, not RouteMissing.
                $Global:PesterGatewayRouteReadCount = 0
                $Global:PesterGatewayRouteMissingAfter = 1
                $routeLostResult = Test-SdnGatewayPeerNextHopArp -SampleCount 3 -SampleIntervalSeconds 0 -SettlingPeriodSeconds 0
                foreach ($peerResult in $routeLostResult.Properties) {
                    $peerResult.Result | Should -Be 'UNKNOWN'
                    $peerResult.ReasonCode | Should -Be 'AssociationChangedDuringSampling'
                    $peerResult.RouteSelectionStatus | Should -Be 'RouteMissing'
                    $peerResult.SampleHistoryUtc.Count | Should -Be 1
                    $peerResult.DestinationPrefix | Should -Be '10.20.30.0/24'
                }

                $Global:PesterGatewayRouteReadCount = 0
                $Global:PesterGatewayRouteMissingAfter = 0
                $noRouteResult = Test-SdnGatewayPeerNextHopArp -SampleCount 3 -SampleIntervalSeconds 0 -SettlingPeriodSeconds 0
                $noRouteResult.Result | Should -Be 'FAIL'
                $noRouteResult.Properties[0].ReasonCode | Should -Be 'RouteMissing'
                $noRouteResult.Properties[0].SampleHistoryUtc.Count | Should -Be 0
                $Global:PesterGatewayRouteMissingAfter = $null

                $Global:PesterGatewayPeerCount = 1
                $Global:PesterGatewayNeighborReadCount = 0
                $Global:PesterGatewayProtocolIFType = 4096
                $Global:PesterGatewayMediaType = 'Tunnel'
                $Global:PesterGatewayNeighborDiscoverySupported = $false
                $nonArpResult = Test-SdnGatewayPeerNextHopArp -SampleCount 2 -SampleIntervalSeconds 0 -SettlingPeriodSeconds 0
                $nonArpResult.Properties[0].Result | Should -Be 'NotApplicable'
                $nonArpResult.Properties[0].ReasonCode | Should -Be 'PathDoesNotUseEthernetArp'
                $Global:PesterGatewayProtocolIFType = 4096
                $Global:PesterGatewayMediaType = '802.3'
                $Global:PesterGatewayNeighborDiscoverySupported = $true

                $Global:PesterGatewayDomainStatus = 'Disabled'
                $inactiveDomainResult = Test-SdnGatewayPeerNextHopArp -SampleCount 2 -SampleIntervalSeconds 0 -SettlingPeriodSeconds 0
                $inactiveDomainResult.Properties[0].Result | Should -Be 'NotApplicable'
                $inactiveDomainResult.Properties[0].ReasonCode | Should -Be 'PeerOrDomainNotExpectedToConnect'
                $Global:PesterGatewayDomainStatus = 'Enabled'

                $Global:PesterGatewayNeighborState = 'Reachable'
                $Global:PesterGatewayNextHop = '0.0.0.0'
                $onLinkResult = Test-SdnGatewayPeerNextHopArp -SampleCount 2 -SampleIntervalSeconds 0 -SettlingPeriodSeconds 0
                $onLinkResult.Result | Should -Be 'PASS'
                $onLinkResult.Properties[0].NeighborTargetIPAddress | Should -Be '10.20.30.44'
                $onLinkResult.Properties[0].NeighborTargetKind | Should -Be 'OnLinkPeer'

                $Global:PesterGatewayNextHop = '192.0.2.1'
                $Global:PesterGatewayNeighborState = 'Stale'
                $staleResult = Test-SdnGatewayPeerNextHopArp -SampleCount 2 -SampleIntervalSeconds 0 -SettlingPeriodSeconds 0
                $staleResult.Result | Should -Be 'PASS'
                $staleResult.Properties[0].ReasonCode | Should -Be 'NeighborHasValidMac'

                $Global:PesterGatewayNeighborState = $null
                $missingResult = Test-SdnGatewayPeerNextHopArp -SampleCount 2 -SampleIntervalSeconds 0 -SettlingPeriodSeconds 0
                $missingResult.Result | Should -Be 'UNKNOWN'
                $missingResult.Properties[0].ReasonCode | Should -Be 'NeighborNotObserved'
                Remove-Variable -Name PesterGatewayNeighborState -Scope Global
                Remove-Variable -Name PesterGatewayNextHop -Scope Global
                Remove-Variable -Name PesterGatewayProtocolIFType -Scope Global
                Remove-Variable -Name PesterGatewayMediaType -Scope Global
                Remove-Variable -Name PesterGatewayNeighborDiscoverySupported -Scope Global
                Remove-Variable -Name PesterGatewayDomainStatus -Scope Global
                Remove-Variable -Name PesterGatewayPeerCount -Scope Global
                Remove-Variable -Name PesterGatewayNeighborReadCount -Scope Global
                Remove-Variable -Name PesterGatewayNeighborStateSequence -Scope Global
                Remove-Variable -Name PesterGatewayRouteReadCount -Scope Global
                Remove-Variable -Name PesterGatewayRouteChangeAfter -Scope Global
                Remove-Variable -Name PesterGatewayRouteMissingAfter -Scope Global
                Remove-Variable -Name PesterGatewayInterfaceInventoryReadCount -Scope Global
                Remove-Variable -Name PesterGatewaySleepCount -Scope Global
                Remove-Variable -Name PesterGatewayRefreshMode -Scope Global
                Remove-Variable -Name PesterGatewayDomainReadCount -Scope Global
                Remove-Variable -Name PesterGatewayRefreshedDomainStatus -Scope Global
            }
        }

        It "Debug-SdnGateway forwards sampling parameters and rolls up FAIL > WARNING > UNKNOWN > PASS" {
            InModuleScope SdnDiag.Health {
                Mock Confirm-IsRasGateway { }
                Mock Get-SdnModuleConfiguration -RemoveParameterType Role {
                    [PSCustomObject]@{ properties = [PSCustomObject]@{ services = @{ RemoteAccess = @{} } } }
                }
                $Global:PesterGatewayRollup = @{}
                foreach ($testName in @('Test-SdnNonSelfSignedCertificateInTrustedRootStore', 'Test-SdnDiagnosticsCleanupTaskEnabled',
                        'Test-SdnAdapterPerformanceSetting', 'Test-SdnGatewayRemoteAccessCimClass', 'Test-SdnGatewayPeerNextHopArp', 'Test-SdnServiceState')) {
                    $Global:PesterGatewayRollup[$testName] = 'PASS'
                    Mock $testName ([scriptblock]::Create("[PSCustomObject]@{ Name = '$testName'; Result = `$Global:PesterGatewayRollup['$testName'] }"))
                }

                $report = Debug-SdnGateway -PeerNeighborSampleCount 4 -PeerNeighborSampleIntervalSeconds 7 -PeerNeighborSettlingPeriodSeconds 9
                $report.Result | Should -Be 'PASS'
                Should -Invoke Test-SdnGatewayPeerNextHopArp -Times 1 -Exactly -ParameterFilter {
                    $SampleCount -eq 4 -and $SampleIntervalSeconds -eq 7 -and $SettlingPeriodSeconds -eq 9
                }

                $Global:PesterGatewayRollup['Test-SdnGatewayPeerNextHopArp'] = 'UNKNOWN'
                (Debug-SdnGateway).Result | Should -Be 'UNKNOWN'

                $Global:PesterGatewayRollup['Test-SdnAdapterPerformanceSetting'] = 'WARNING'
                (Debug-SdnGateway).Result | Should -Be 'WARNING'

                $Global:PesterGatewayRollup['Test-SdnAdapterPerformanceSetting'] = 'FAIL'
                $Global:PesterGatewayRollup['Test-SdnServiceState'] = 'WARNING'
                (Debug-SdnGateway).Result | Should -Be 'FAIL'

                $Global:PesterGatewayRollup['Test-SdnAdapterPerformanceSetting'] = 'PASS'
                $Global:PesterGatewayRollup['Test-SdnGatewayPeerNextHopArp'] = 'FAIL'
                $Global:PesterGatewayRollup['Test-SdnNonSelfSignedCertificateInTrustedRootStore'] = 'WARNING'
                (Debug-SdnGateway).Result | Should -Be 'FAIL'
                Remove-Variable -Name PesterGatewayRollup -Scope Global
            }
        }
    }

Describe 'Health - Test-VMNetAdapterDuplicateMacAddress unique addresses' {
    It "Returns PASS when all VM network adapter MAC addresses are unique" {
        InModuleScope SdnDiag.Health {
            Mock Confirm-IsServer {}
            Mock Get-SdnVMNetworkAdapter {
                @(
                    [PSCustomObject]@{ MacAddress = '001122334455'; VMName = 'VM1'; Name = 'NetAdapter1'; Status = 'Ok' }
                    [PSCustomObject]@{ MacAddress = 'AABBCCDDEEFF'; VMName = 'VM2'; Name = 'NetAdapter2'; Status = 'Ok' }
                )
            }
            $result = Test-VMNetAdapterDuplicateMacAddress
            $result.Result | Should -Be 'PASS'
            $result.Remediation | Should -BeNullOrEmpty
        }
    }
}
