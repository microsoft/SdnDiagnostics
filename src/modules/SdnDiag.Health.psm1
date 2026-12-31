# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

Import-Module $PSScriptRoot\SdnDiag.Common.psm1
Import-Module $PSScriptRoot\SdnDiag.Server.psm1
Import-Module $PSScriptRoot\SdnDiag.NetworkController.psm1
Import-Module $PSScriptRoot\SdnDiag.NetworkController.FC.psm1
Import-Module $PSScriptRoot\SdnDiag.NetworkController.SF.psm1
Import-Module $PSScriptRoot\SdnDiag.Utilities.psm1

$configurationData = Import-PowerShellDataFile -Path "$PSScriptRoot\SdnDiag.Health.Config.psd1"
New-Variable -Name 'SdnDiagnostics_Health' -Scope 'Script' -Force -Value @{
    Cache  = @{}
    Config = $configurationData
}

##########################
#### CLASSES & ENUMS #####
##########################

##########################
#### FAULT HELPERS   #####
##########################

# pInvoke definition for fault APIs
$signature = @'
[DllImport("hcihealthutils.dll", CharSet = CharSet.Unicode, SetLastError = false)]
public static extern int HciModifyFault(
    string entityType,
    string entityKey,
    string entityDescription,
    string entityLocation,
    string entityUniqueKey,
    uint action,
    string faultType,
    uint urgency,
    string title,
    string description,
    string actions,
    uint flag);

[DllImport("hcihealthutils.dll", CharSet = CharSet.Unicode, SetLastError = false)]
public static extern int HciModifyRelationship(
    string entityType,
    string entityKey,
    string entityDescription,
    string entityLocation,
    string entityUniqueKey,
    uint action,
    string parentEntityType,
    string parenetEntityKey,
    string parentEntityDescription,
    string parentEntityLocation,
    string parentEntityUniqueKey,
    string groupKey,
    uint urgency,
    uint relationshipType,
    uint flag);
'@

function LogWmiHealthFault {

    <#
        .SYNOPSIS
        Logs the WMI version of the health fault

        .PARAMETER fault
        The fault to log
    #>

    param(
        [object] $fault
    )
    Write-Verbose "    WmiFault:"
    Write-Verbose "    (FaultId) $($fault.FaultId)"
    Write-Verbose "    (FaultingObjectDescription) $($fault.FaultingObjectDescription)"
    Write-Verbose "    (FaultingObjectLocation) $($fault.FaultingObjectLocation)"
    Write-Verbose "    (FaultingObjectType) $($fault.FaultingObjectType)"
    Write-Verbose "    (FaultingObjectUniqueId) $($fault.FaultingObjectUniqueId)"
    Write-Verbose "    (FaultTime) $($fault.FaultTime)"
    Write-Verbose "    (FaultType) $($fault.FaultType)"
    Write-Verbose "    (Reason) $($fault.Reason)"
}

function DeleteFaultById {
    <#
        .SYNOPSIS
        Deletes a fault by its unique ID

        .PARAMETER faultUniqueID
        The unique ID of the fault to delete
    #>
    param(
        [string] $faultUniqueID
    )

    if ([string]::IsNullOrEmpty($faultUniqueID)) {
        throw "Empty faultID"
    }

    InitFaults
    Write-Verbose "DeleteFaultById $faultId"
    $fault = Get-HealthFault | Where-Object { $_.FaultId -eq $faultUniqueID }

    if ($null -eq $fault) {
        throw "Fault with ID $faultUniqueID not found"
    }
    else {
        LogWmiHealthFault -fault $fault
    }

    [Microsoft.NetworkHud.FunctionalTests.Module.HciHealthUtils]::HciModifyFault( `
            $fault.FaultingObjectType, `
            $fault.FaultingObjectUniqueId, `
            "", `
            $fault.FaultingObjectUniqueId, `
            $fault.FaultingObjectUniqueId, `
            $HCI_MODIFY_FAULT_ACTION_REMOVE, `
            $fault.FaultType, `
            $HEALTH_URGENCY_UNHEALTHY, `
            "", `
            "", `
            "", `
            $HCI_MODIFY_FAULT_FLAG_NONE) | Out-Null
}

function InitFaults {
    <#
        .SYNOPSIS
        Initializes defaults and constants for fault handling
    #>

    [CmdletBinding()]
    param()

    Write-Verbose "InitFaults"
    if (-not ("Microsoft.NetworkHud.FunctionalTests.Module.HciHealthUtils" -as [type])) {
        Add-Type -MemberDefinition $signature -Name "HciHealthUtils" -Namespace "Microsoft.NetworkHud.FunctionalTests.Module" | Out-Null
        Write-Verbose "Registered HCI fault utilities"
    }

    New-Variable -Name 'HCI_MODIFY_FAULT_ACTION_MODIFY' -Scope 'Script' -Force -Value 0
    New-Variable -Name 'HCI_MODIFY_FAULT_ACTION_REMOVE' -Scope 'Script' -Force -Value 1

    New-Variable -Name 'HCI_MODIFY_RELATIONSHIP_ACTION_MODIFY' -Scope 'Script' -Force -Value 0
    New-Variable -Name 'HCI_MODIFY_RELATIONSHIP_ACTION_REMOVE' -Scope 'Script' -Force -Value 1

    New-Variable -Name 'HEALTH_RELATIONSHIP_UNKNOWN' -Scope 'Script' -Force -Value 0
    New-Variable -Name 'HEALTH_RELATIONSHIP_COMPOSITION' -Scope 'Script' -Force -Value 1
    New-Variable -Name 'HEALTH_RELATIONSHIP_CONTAINMENT' -Scope 'Script' -Force -Value 2
    New-Variable -Name 'HEALTH_RELATIONSHIP_COLLECTION' -Scope 'Script' -Force -Value 3

    New-Variable -Name 'HEALTH_URGENCY_UNKNOWN' -Scope 'Script' -Force -Value 255
    New-Variable -Name 'HEALTH_URGENCY_HEALTHY' -Scope 'Script' -Force -Value 0
    New-Variable -Name 'HEALTH_URGENCY_WARNING' -Scope 'Script' -Force -Value 1
    New-Variable -Name 'HEALTH_URGENCY_UNHEALTHY' -Scope 'Script' -Force -Value 2

    New-Variable -Name 'HCI_MODIFY_FAULT_FLAG_NONE' -Scope 'Script' -Force -Value 0
    New-Variable -Name 'HCI_MODIFY_RELATIONSHIP_FLAG_NONE' -Scope 'Script' -Force -Value 0

    New-Variable -Name 'LOG_NAME' -Scope 'Script' -Force -Value 'SdnHealthService'
    New-Variable -Name 'LOG_CHANNEL' -Scope 'Script' -Force -Value 'Admin'
    New-Variable -Name 'LOG_SOURCE' -Scope 'Script' -Force -Value 'HealthService'

    [bool] $eventLogFound = $false
    try {
        $evtLog = Get-EventLog -LogName $script:LOG_NAME -Source $script:LOG_SOURCE -ErrorAction SilentlyContinue
        if ($null -ne $evtLog) {
            $eventLogFound = $true
        }
    }
    catch {
        #get-eventlog throws even on erroraction silentlycontinue
    }

    try {
        if ($eventLogFound -eq $false) {
            New-EventLog -LogName $script:LOG_NAME -Source $script:LOG_SOURCE -ErrorAction SilentlyContinue
        }
    }
    catch {
        #failure to create event log is non-fatal
    }
}

##########################
#### ARG COMPLETERS ######
##########################

$argScriptBlock = @{
    Role = {
        param($commandName, $parameterName, $wordToComplete, $commandAst, $fakeBoundParameters)
        $result = (Get-SdnFabricInfrastructureResult)
        if ([string]::IsNullOrEmpty($wordToComplete)) {
            return ($result.Role | Sort-Object -Unique)
        }

        return $result.Role | Where-Object { $_ -like "*$wordToComplete*" } | Sort-Object
    }
    Name = {
        param($commandName, $parameterName, $wordToComplete, $commandAst, $fakeBoundParameters)
        $result = (Get-SdnFabricInfrastructureResult).RoleTest.HealthTest
        if ([string]::IsNullOrEmpty($wordToComplete)) {
            return ($result.Name | Sort-Object -Unique)
        }

        return $result | Where-Object { $_.Name -like "*$wordToComplete*" } | Sort-Object
    }
}

Register-ArgumentCompleter -CommandName 'Get-SdnFabricInfrastructureResult' -ParameterName 'Role' -ScriptBlock $argScriptBlock.Role
Register-ArgumentCompleter -CommandName 'Get-SdnFabricInfrastructureResult' -ParameterName 'Name' -ScriptBlock $argScriptBlock.Name

##########################
####### FUNCTIONS ########
##########################

function New-SdnHealthTest {
    param (
        [Parameter(Mandatory = $false)]
        [System.String]$Name = (Get-PSCallStack)[0].Command
    )

    $details = Get-HealthData -Property 'HealthValidations' -Id $Name

    $object = [PSCustomObject]@{
        Name           = $Name
        FriendlyName   = $details.FriendlyName
        Impact         = $details.Impact
        Result         = 'PASS' # default to PASS. Allowed values are PASS, WARNING, FAIL, UNKNOWN
        Description    = $details.Description
        PublicDocs     = $details.PublicDocUrl
        OccurrenceTime = [System.DateTime]::UtcNow
        Properties     = @()
        Remediation    = @()
    }

    return $object
}

function New-SdnRoleHealthReport {
    param (
        [Parameter(Mandatory = $true)]
        [System.String]$Role
    )

    $object = [PSCustomObject]@{

        Role           = $Role
        ComputerName   = $env:COMPUTERNAME
        Result         = 'PASS' # default to PASS. Allowed values are PASS, WARNING, FAIL, UNKNOWN
        OccurrenceTime = [System.DateTime]::UtcNow
        HealthTest     = @() # array of New-SdnHealthTest objects
    }

    return $object
}

function New-SdnFabricHealthReport {
    param (
        [Parameter(Mandatory = $true)]
        [System.String]$Role
    )

    $object = [PSCustomObject]@{
        OccurrenceTime = [System.DateTime]::UtcNow
        Role           = $Role
        Result         = 'PASS' # default to PASS. Allowed values are PASS, WARNING, FAIL, UNKNOWN
        RoleTest       = @() # array of New-SdnRoleHealthReport objects
    }

    return $object
}


function Get-HealthData {
    param (
        [Parameter(Mandatory = $true)]
        [System.String]$Property,

        [Parameter(Mandatory = $true)]
        [System.String]$Id
    )

    $results = $script:SdnDiagnostics_Health.Config[$Property]
    return ($results[$Id])
}

function Write-HealthValidationInfo {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [String]$ComputerName,

        [Parameter(Mandatory = $true)]
        [String]$Name,

        [Parameter(Mandatory = $false)]
        [String[]]$Remediation,

        [Parameter(Mandatory = $false)]
        [object]$Properties,

        [Parameter(Mandatory = $false)]
        [ValidateSet('WARNING', 'FAIL', 'FAILURE', 'UNKNOWN', IgnoreCase = $true)]
        [string]$Severity
    )

    switch ($Severity) {
        'WARNING' { 
            $Severity = 'Warning'
            $foregroundColor = 'Yellow'
        }
        'FAIL' { 
            $Severity = 'Failure'
            $foregroundColor = 'Red'
        }
        'FAILURE' { 
            $Severity = 'Failure'
            $foregroundColor = 'Red'
        }
        'UNKNOWN' {
            $Severity = 'Unknown'
            $foregroundColor = 'Gray'
        }
    }

    $details = Get-HealthData -Property 'HealthValidations' -Id $Name

    $outputString += "`r`n`r`n"
    $outputString += "--------------------------`r`n"
    $outputString += "[$ComputerName] $Name"
    $outputString += "`r`n`r`n"
    $outputString += "Description:`t$($details.Description)`r`n"
    $outputString += "Impact:`t`t$($details.Impact)`r`n"
    $outputString += "Severity:`t$Severity`r`n"

    if (-NOT [string]::IsNullOrEmpty($Remediation)) {
        $remediationItems = @($Remediation)
        if ($remediationItems.Count -eq 1) {
            $outputString += "Remediation:`t$($remediationItems[0])`r`n"
        }
        else {
            $outputString += "Remediation:`r`n`t- $($remediationItems -join "`r`n`t- ")`r`n"
        }
    }

    if ($null -ne $Properties -and @($Properties).Count -gt 0) {
        $outputString += "`r`nProperties:`r`n"
        foreach ($prop in @($Properties)) {
            $outputString += "`t$($prop | Format-List | Out-String)".TrimEnd()
            $outputString += "`r`n"
        }
    }

    if (-NOT [string]::IsNullOrEmpty($details.PublicDocUrl)) {
        $outputString += "`r`n"
        $outputString += "Additional information can be found at $($details.PublicDocUrl).`r`n"
    }

    $outputString += "`r`n--------------------------`r`n"
    $outputString | Write-Host -ForegroundColor $foregroundColor
}

function Debug-SdnFabricInfrastructure {
    <#
    .SYNOPSIS
        Executes a series of fabric validation tests to validate the state and health of the underlying components within the SDN fabric.
    .PARAMETER NetworkController
        Specifies the name or IP address of the network controller node on which this cmdlet operates. The parameter is optional if running on network controller node.
    .PARAMETER ComputerName
        Type the NetBIOS name, an IP address, or a fully qualified domain name of one or more remote computers.
    .PARAMETER Role
        The specific SDN role(s) to perform tests and validations for. If ommitted, defaults to all roles.
	.PARAMETER Credential
		Specifies a user account that has permission to perform this action. The default is the current user.
    .PARAMETER NcRestCertificate
        Specifies the client certificate that is used for a secure web request to Network Controller REST API.
        Enter a variable that contains a certificate or a command or expression that gets the certificate.
    .PARAMETER NcRestCredential
        Specifies a user account that has permission to perform this action against the Network Controller REST API. The default is the current user.
    .PARAMETER SkipSummaryDisplay
        Switch parameter to skip displaying the summary of results to the console.
    .EXAMPLE
        PS> Debug-SdnFabricInfrastructure
    .EXAMPLE
        PS> Debug-SdnFabricInfrastructure -NetworkController 'NC01' -Credential (Get-Credential) -NcRestCredential (Get-Credential)
    #>

    [CmdletBinding(DefaultParameterSetName = 'Role')]
    param (
        [Parameter(Mandatory = $false, ParameterSetName = 'Role')]
        [Parameter(Mandatory = $false, ParameterSetName = 'ComputerName')]
        [System.String]$NetworkController = $env:COMPUTERNAME,

        [Parameter(Mandatory = $false, ParameterSetName = 'Role')]
        [ValidateSet('Gateway', 'NetworkController', 'Server', 'LoadBalancerMux')]
        [String[]]$Role = ('Gateway', 'LoadBalancerMux', 'NetworkController', 'Server'),

        [Parameter(Mandatory = $true, ParameterSetName = 'ComputerName')]
        [System.String[]]$ComputerName,

        [Parameter(Mandatory = $false, ParameterSetName = 'Role')]
        [Parameter(Mandatory = $false, ParameterSetName = 'ComputerName')]
        [System.Management.Automation.PSCredential]
        [System.Management.Automation.Credential()]
        $Credential = [System.Management.Automation.PSCredential]::Empty,

        [Parameter(Mandatory = $false, ParameterSetName = 'Role')]
        [Parameter(Mandatory = $false, ParameterSetName = 'ComputerName')]
        [System.Management.Automation.PSCredential]
        [System.Management.Automation.Credential()]
        $NcRestCredential = [System.Management.Automation.PSCredential]::Empty,

        [Parameter(Mandatory = $false, ParameterSetName = 'Role')]
        [Parameter(Mandatory = $false, ParameterSetName = 'ComputerName')]
        [X509Certificate]$NcRestCertificate,

        [Parameter(Mandatory = $false, ParameterSetName = 'Role')]
        [Parameter(Mandatory = $false, ParameterSetName = 'ComputerName')]
        [switch]$SkipSummaryDisplay
    )

    # if we are running in a remote session, we need to do some extra validation
    if ($PSSenderInfo) {
        # if we are running in a remote session and CredSSP is not enabled, then we need to ensure that
        # the user has supplied -Credential to avoid double-hop authentication issues
        if (-not (Get-WSManCredSSPState)) {
            if ($Credential -ieq [System.Management.Automation.PSCredential]::Empty -or $null -ieq $Credential) {
                throw New-Object System.NotSupportedException("Debug-SdnFabricInfrastructure cannot be run in a remote session without supplying -Credential.")
            }
        }
    }
    if (Test-ComputerNameIsLocal -ComputerName $NetworkController) {
        Confirm-IsNetworkController
    }

    $script:SdnDiagnostics_Health.Cache = $null
    $aggregateHealthReport = @()
    $dateTimeNow = Get-Date -Format 'yyyyMMdd-HHmmss'
    $dateTimeNowFormatted = Get-Date -Format 'yyyy-MM-dd HH:mm:ss UTC'

    $transcriptDirectory = Get-WorkingDirectory
    $transcriptPath = "{0}\SdnFabricHealthReport_{1}.txt" -f $transcriptDirectory, $dateTimeNow
    $null = Start-Transcript -Path $transcriptPath -Force

    if ($PSBoundParameters.ContainsKey('NcRestCertificate')) {
        $restCredParam = @{ NcRestCertificate = $NcRestCertificate }
    }
    else {
        $restCredParam = @{ NcRestCredential = $NcRestCredential }
    }

    "Starting SDN Fabric Infrastructure health validation at {0}" -f $dateTimeNowFormatted | Trace-Output -Level:Information
    $environmentInfo = Get-SdnInfrastructureInfo -NetworkController $NetworkController -Credential $Credential @restCredParam
    if ($null -eq $environmentInfo) {
        throw New-Object System.NullReferenceException("Unable to retrieve environment details")
    }

    $ncRestParams = $restCredParam.Clone()
    $ncRestParams.Add('NcUri', $environmentInfo.NcUrl)
    $ncRestParamsResource = $ncRestParams.Clone()
    $ncRestParamsResource.Add('ResourceId', [string]::Empty)
    $ncRestParamsResource.Add('Resource', [string]::Empty)

    try {
        # if we opted to specify the ComputerName rather than Role, we need to determine which role
        # the computer names are associated with
        if ($PSCmdlet.ParameterSetName -ieq 'ComputerName') {
            $Role = @()
            $ComputerName | ForEach-Object {
                $computerRole = $_ | Get-SdnRole -EnvironmentInfo $environmentInfo
                if ($computerRole) {
                    $Role += $computerRole
                }
            }
        }

        $Role = $Role | Sort-Object -Unique
        foreach ($object in $Role) {
            "Processing tests for {0} role" -f $object.ToString() | Trace-Output -Level:Information
            $config = Get-SdnModuleConfiguration -Role $object.ToString()

            $roleHealthReport = New-SdnFabricHealthReport -Role $object.ToString()
            $sdnFabricDetails = [PSCustomObject]@{
                ComputerName    = $null
                NcUrl           = $environmentInfo.NcUrl
                Role            = $config
                EnvironmentInfo = $environmentInfo
            }

            # check to see if we were provided a specific computer(s) to test against
            # otherwise we will want to pick up the node name(s) from the environment info
            if ($ComputerName) {
                $sdnFabricDetails.ComputerName = $ComputerName
            }
            else {
                # in scenarios where there are not mux(es) or gateway(s) then we need to gracefully handle this
                # and move to the next role for processing
                if ($null -ieq $environmentInfo[$object.ToString()]) {
                    "Unable to locate fabric nodes for {0}. Skipping health tests." -f $object.ToString() | Trace-Output -Level:Warning
                    continue
                }

                $sdnFabricDetails.ComputerName = $environmentInfo[$object.ToString()]
            }

            # before proceeding with tests, ensure that the computer objects we are testing against are running the latest version of SdnDiagnostics
            Install-SdnDiagnostics -ComputerName $sdnFabricDetails.ComputerName -Credential $Credential

            $params = @{
                ComputerName = $sdnFabricDetails.ComputerName
                Credential   = $Credential
                ScriptBlock  = $null
            }

            switch ($object) {
                'Gateway' { $params.ScriptBlock = { Debug-SdnGateway } }
                'LoadBalancerMux' { $params.ScriptBlock = { Debug-SdnLoadBalancerMux } }
                'NetworkController' { $params.ScriptBlock = { Debug-SdnNetworkController } }
                'Server' { $params.ScriptBlock = { Debug-SdnServer } }
            }

            $healthReport = Invoke-SdnCommand @params

            # update the health report results with the configuration/provisioning state of the resources
            switch ($object) {
                'Gateway' {
                    $ncRestParamsResource.Resource = 'Gateways'
                    $sdnGateways = Get-SdnGateway @ncRestParams
                    foreach ($gateway in $sdnGateways){
                        $ncRestParamsResource.ResourceId = $gateway.ResourceId
                        $mgmtFqdnIpAddress = Get-SdnGateway @ncRestParams -ResourceId $gateway.ResourceId -ManagementAddressOnly
                        $netBiosFQDN = Get-ComputerNameFQDNandNetBIOS -ComputerName $mgmtFqdnIpAddress
                        foreach ($report in $healthReport) {
                            if ($report.ComputerName -ieq $netBiosFQDN.ComputerNameNetBIOS -or $report.ComputerName -ieq $netBiosFQDN.ComputerNameFQDN) {
                                $report.HealthTest += @(
                                    Test-SdnResourceProvisioningState @ncRestParamsResource
                                    Test-SdnResourceConfigurationState @ncRestParamsResource
                                )
                            }
                        }
                    }
                }
                'LoadBalancerMux' {
                    $ncRestParamsResource.Resource = 'LoadBalancerMuxes'
                    $sdnMuxes = Get-SdnLoadBalancerMux @ncRestParams
                    foreach ($mux in $sdnMuxes){
                        $ncRestParamsResource.ResourceId = $mux.ResourceId
                        $mgmtFqdnIpAddress = Get-SdnLoadBalancerMux @ncRestParams -ResourceId $mux.ResourceId -ManagementAddressOnly
                        $netBiosFQDN = Get-ComputerNameFQDNandNetBIOS -ComputerName $mgmtFqdnIpAddress
                        foreach ($report in $healthReport) {
                            if ($report.ComputerName -ieq $netBiosFQDN.ComputerNameNetBIOS -or $report.ComputerName -ieq $netBiosFQDN.ComputerNameFQDN) {
                                $report.HealthTest += @(
                                    Test-SdnResourceProvisioningState @ncRestParamsResource
                                    Test-SdnResourceConfigurationState @ncRestParamsResource
                                )
                            }
                        }
                    }
                }
                'NetworkController' {
                    # we do not need to do anything here for provisioning or configuration state.
                }
                'Server' {
                    $ncRestParamsResource.Resource = 'Servers'
                    $sdnServers = Get-SdnServer @ncRestParams
                    foreach ($server in $sdnServers){
                        $ncRestParamsResource.ResourceId = $server.ResourceId
                        $mgmtFqdnIpAddress = Get-SdnServer @ncRestParams -ResourceId $server.ResourceId -ManagementAddressOnly
                        $netBiosFQDN = Get-ComputerNameFQDNandNetBIOS -ComputerName $mgmtFqdnIpAddress
                        foreach ($report in $healthReport) {
                            if ($report.ComputerName -ieq $netBiosFQDN.ComputerNameNetBIOS -or $report.ComputerName -ieq $netBiosFQDN.ComputerNameFQDN) {
                                $report.HealthTest += @(
                                    Test-SdnResourceProvisioningState @ncRestParamsResource
                                    Test-SdnResourceConfigurationState @ncRestParamsResource
                                )
                            }
                        }
                    }
                }
            }

            $roleHealthReport.RoleTest += $healthReport
            foreach ($test in $roleHealthReport.RoleTest.HealthTest) {
                if ($test.Result -ieq 'WARNING') {
                    $roleHealthReport.Result = 'WARNING'
                }
                elseif ($test.Result -ieq 'FAIL') {
                    $roleHealthReport.Result = 'FAIL'
                    break
                }
                elseif ($test.Result -ieq 'UNKNOWN' -and $roleHealthReport.Result -eq 'PASS') {
                    $roleHealthReport.Result = 'UNKNOWN'
                }
            }

            $aggregateHealthReport += $roleHealthReport
        }
    }
    catch {
        $_ | Trace-Exception
        $_ | Write-Error
    }
    finally {
        if ($aggregateHealthReport -and (-not $SkipSummaryDisplay)) {

            # Display SDN Health Validation Report Header
            $reportHeader = @"

===============================================================================
                      SDN HEALTH VALIDATION REPORT                          
===============================================================================

"@
            Write-Host $reportHeader -ForegroundColor Cyan

            # Calculate aggregate summary
            $allRoles = ($aggregateHealthReport | Select-Object -ExpandProperty Role) -join ', '
            $allSdnNodes = ($aggregateHealthReport | ForEach-Object { $_.RoleTest.ComputerName } | Sort-Object -Unique) -join ', '

            # Determine overall health state (worst case wins: FAIL > WARNING > UNKNOWN > PASS)
            $overallState = 'PASS'
            foreach ($report in $aggregateHealthReport) {
                if ($report.Result -ieq 'FAIL') {
                    $overallState = 'FAILURE'
                    break
                }
                elseif ($report.Result -ieq 'WARNING' -and $overallState -ne 'FAILURE') {
                    $overallState = 'WARNING'
                }
                elseif ($report.Result -ieq 'UNKNOWN' -and $overallState -eq 'PASS') {
                    $overallState = 'UNKNOWN'
                }
            }

            # Set color based on overall state
            $stateColor = switch ($overallState) {
                'PASS' { 'Green' }
                'WARNING' { 'Yellow' }
                'FAILURE' { 'Red' }
                'UNKNOWN' { 'Gray' }
            }

            # Display summary
            Write-Host "Report Generated: " -NoNewline -ForegroundColor Gray
            Write-Host $dateTimeNowFormatted -ForegroundColor White
            Write-Host "Roles Tested:     " -NoNewline -ForegroundColor Gray
            Write-Host $allRoles -ForegroundColor White
            Write-Host "Nodes Tested:     " -NoNewline -ForegroundColor Gray
            Write-Host $allSdnNodes -ForegroundColor White
            Write-Host "Overall State:    " -NoNewline -ForegroundColor Gray
            Write-Host $overallState -ForegroundColor $stateColor
            Write-Host ""

            # enumerate all the roles that were tested so we can determine if any completed with Warning or FAIL
            $aggregateHealthReport | ForEach-Object {
                if ($_.Result -ine 'PASS') {
                    # enumerate all the individual role tests performed so we can determine if any completed that are not PASS
                    $_.RoleTest | ForEach-Object {
                        $c = $_.ComputerName
                        $_.HealthTest | ForEach-Object {

                            # enum only the health tests that failed
                            if ($_.Result -ine 'PASS') {
                                # add the remediation steps to an array list so we can pass it to the Write-HealthValidationInfo function
                                # otherwise if we pass it directly, it will be treated as a single string
                                $remediationList = [System.Collections.ArrayList]::new()
                                $_.Remediation | ForEach-Object { [void]$remediationList.Add($_) }

                                Write-HealthValidationInfo -ComputerName $c -Name $_.Name -Remediation $remediationList -Properties $_.Properties -Severity $_.Result
                            }
                        }
                    }
                }
            }

            # Display SDN Health Validation Report Footer
            $reportFooter = @"

===============================================================================
                    END OF SDN HEALTH VALIDATION REPORT                     
===============================================================================

"@
            Write-Host $reportFooter -ForegroundColor Cyan

            # save the aggregate health report to cache so we can use it for further analysis
            $script:SdnDiagnostics_Health.Cache = $aggregateHealthReport
        }
    }

    $null = Stop-Transcript
    "Transcript saved to {0}" -f $transcriptPath | Trace-Output -Level:Information

    if ($script:SdnDiagnostics_Health.Cache) {
        "Results for fabric health have been saved to cache for further analysis. Use 'Get-SdnFabricInfrastructureResult' to examine the results." | Trace-Output
        return $script:SdnDiagnostics_Health.Cache
    }
}

function Get-SdnFabricInfrastructureResult {
    <#
        .SYNOPSIS
            Returns the results that have been saved to cache as part of running Debug-SdnFabricInfrastructure.
        .PARAMETER Role
            The name of the SDN role that you want to return test results from within the cache.
        .PARAMETER Name
            The name of the test results you want to examine.
        .EXAMPLE
            PS> Get-SdnFabricInfrastructureResult
        .EXAMPLE
            PS> Get-SdnFabricInfrastructureResult -Role Server
        .EXAMPLE
            PS> Get-SdnFabricInfrastructureResult -Role Server -Name 'Test-SdnServiceState'
    #>

    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false)]
        [String]$Role,

        [Parameter(Mandatory = $false)]
        [System.String]$Name
    )

    $cacheResults = $script:SdnDiagnostics_Health.Cache

    if ($PSBoundParameters.ContainsKey('Role')) {
        if ($cacheResults) {
            $cacheResults = $cacheResults | Where-Object { $_.Role -eq $Role }
        }
    }

    if ($PSBoundParameters.ContainsKey('Name')) {
        if ($cacheResults) {
            $cacheResults = $cacheResults.HealthValidation | Where-Object { $_.Name -eq $Name }
        }
    }

    return $cacheResults
}

function Debug-SdnNetworkController {
    [CmdletBinding()]
    param ()

    Confirm-IsNetworkController
    $healthReport = New-SdnRoleHealthReport -Role 'NetworkController'

    try {
        # execute tests for network controller, regardless of the cluster type
        $healthReport.HealthTest += @(
            Test-SdnNonSelfSignedCertificateInTrustedRootStore
            Test-SdnEncryptionCertificateIsPresent 
        )

        # execute tests based on the cluster type
        switch ($Global:SdnDiagnostics.EnvironmentInfo.ClusterConfigType) {
            'FailoverCluster' {
                $healthReport.HealthTest += @(
                    Test-SdnDiagnosticsCleanupTaskEnabled -TaskName 'FcDiagnostics'
                )
            }
            'ServiceFabric' {
                $config_sf = Get-SdnModuleConfiguration -Role 'NetworkController_SF'
                [string[]]$services_sf = $config_sf.properties.services.Keys
                $healthReport.HealthTest += @(
                    Test-SdnDiagnosticsCleanupTaskEnabled -TaskName 'SDN Diagnostics Task'
                    Test-SdnNetworkControllerNodeRestInterface
                    Test-SdnServiceFabricApplicationHealth
                    Test-SdnServiceFabricClusterHealth
                    Test-SdnServiceFabricNodeStatus
                )

                foreach ($service in $services_sf) {
                    $healthReport.HealthTest += @(
                        Test-SdnServiceState -ServiceName $service
                    )
                }
            }
        }

        # enumerate all the tests performed so we can determine if any completed with WARNING or FAIL
        # if any of the tests completed with WARNING, we will set the aggregate result to WARNING
        # if any of the tests completed with FAIL, we will set the aggregate result to FAIL and then break out of the foreach loop
        # we will skip tests with PASS, as that is the default value
        foreach ($test in $healthReport.HealthTest) {
            if ($test.Result -eq 'WARNING') {
                $healthReport.Result = $test.Result
            }
            elseif ($test.Result -eq 'FAIL') {
                $healthReport.Result = $test.Result
                break
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $healthReport.Result = 'FAIL'
    }

    return $healthReport
}

function Debug-SdnServer {
    [CmdletBinding()]
    param ()

    Confirm-IsServer
    $config = Get-SdnModuleConfiguration -Role 'Server'
    [string[]]$services = $config.properties.services.Keys
    $healthReport = New-SdnRoleHealthReport -Role 'Server'
    $peerCertName = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\NcHostAgent\Parameters' -Name 'PeerCertificateCName' -ErrorAction Stop

    try {
        # execute tests based on the cluster type
        switch ($Global:SdnDiagnostics.EnvironmentInfo.ClusterConfigType) {
            'ServiceFabric' {
                $healthReport.HealthTest += @(
                    Test-SdnDiagnosticsCleanupTaskEnabled -TaskName 'SDN Diagnostics Task'
                )
            }
            'FailoverCluster' {
                $healthReport.HealthTest += @(
                    Test-SdnDiagnosticsCleanupTaskEnabled -TaskName 'FcDiagnostics'
                )
            }
        }

        # these tests are executed locally and have no dependencies on network controller rest API being available
        $healthReport.HealthTest += @(
            Test-SdnNonSelfSignedCertificateInTrustedRootStore
            Test-SdnEncapOverhead
            Test-VfpDuplicateMacAddress
            Test-VMNetAdapterDuplicateMacAddress
            Test-SdnProviderNetwork
            Test-SdnHostAgentConnectionStateToApiService
            Test-SdnVfpEnabledVMSwitch
            Test-SdnVfpEnabledVMSwitchMultiple
            Test-SdnCertificateExpired
            Test-SdnCertificateMultiple
            Test-SdnNetworkControllerApiNameResolution -Endpoint $peerCertName.PeerCertificateCName
        )

        foreach ($service in $services) {
            $healthReport.HealthTest += @(
                Test-SdnServiceState -ServiceName $service
            )
        }

        # enumerate all the tests performed so we can determine if any completed with WARNING or FAIL
        # if any of the tests completed with WARNING, we will set the aggregate result to WARNING
        # if any of the tests completed with FAIL, we will set the aggregate result to FAIL and then break out of the foreach loop
        # we will skip tests with PASS, as that is the default value
        foreach ($test in $healthReport.HealthTest) {
            if ($test.Result -eq 'WARNING') {
                $healthReport.Result = $test.Result
            }
            elseif ($test.Result -eq 'FAIL') {
                $healthReport.Result = $test.Result
                break
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $healthReport.Result = 'FAIL'
    }

    return $healthReport
}

function Debug-SdnLoadBalancerMux {
    [CmdletBinding()]
    param ()

    Confirm-IsLoadBalancerMux
    $config = Get-SdnModuleConfiguration -Role 'LoadBalancerMux'
    [string[]]$services = $config.properties.services.Keys
    $healthReport = New-SdnRoleHealthReport -Role 'LoadBalancerMux'

    try {
        $healthReport.HealthTest += @(
            Test-SdnNonSelfSignedCertificateInTrustedRootStore
            Test-SdnDiagnosticsCleanupTaskEnabled -TaskName 'SDN Diagnostics Task'
            Test-SdnMuxConnectionStateToSlbManager
            Test-SdnCertificateExpired
            Test-SdnCertificateMultiple
        )

        foreach ($service in $services) {
            $healthReport.HealthTest += @(
                Test-SdnServiceState -ServiceName $service
            )
        }

        # enumerate all the tests performed so we can determine if any completed with WARNING or FAIL
        # if any of the tests completed with WARNING, we will set the aggregate result to WARNING
        # if any of the tests completed with FAIL, we will set the aggregate result to FAIL and then break out of the foreach loop
        # we will skip tests with PASS, as that is the default value
        foreach ($test in $healthReport.HealthTest) {
            if ($test.Result -eq 'WARNING') {
                $healthReport.Result = $test.Result
            }
            elseif ($test.Result -eq 'FAIL') {
                $healthReport.Result = $test.Result
                break
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $healthReport.Result = 'FAIL'
    }

    return $healthReport
}

function Debug-SdnGateway {
    <#
    .SYNOPSIS
        Runs health validations for the local SDN Gateway.
    .DESCRIPTION
        Gateway peer-neighbor sampling is passive and uses the local routing and networking providers.
    .PARAMETER PeerNeighborSampleCount
        Number of bounded neighbor observations to collect for each selected path.
    .PARAMETER PeerNeighborSampleIntervalSeconds
        Delay between neighbor observations.
    .PARAMETER PeerNeighborSettlingPeriodSeconds
        Delay before the first observation.
    .EXAMPLE
        PS> Debug-SdnGateway -PeerNeighborSampleCount 3 -PeerNeighborSampleIntervalSeconds 2
    #>

    [CmdletBinding()]
    param (
        [ValidateRange(2, 5)]
        [int]$PeerNeighborSampleCount = 3,

        [ValidateRange(0, 10)]
        [int]$PeerNeighborSampleIntervalSeconds = 2,

        [ValidateRange(0, 10)]
        [int]$PeerNeighborSettlingPeriodSeconds = 2
    )

    Confirm-IsRasGateway
    $config = Get-SdnModuleConfiguration -Role 'Gateway'
    [string[]]$services = $config.properties.services.Keys
    $healthReport = New-SdnRoleHealthReport -Role 'Gateway'

    try {
        $healthReport.HealthTest += @(
            Test-SdnNonSelfSignedCertificateInTrustedRootStore
            Test-SdnDiagnosticsCleanupTaskEnabled -TaskName 'SDN Diagnostics Task'
            Test-SdnAdapterPerformanceSetting
            Test-SdnGatewayRemoteAccessCimClass
            Test-SdnGatewayPeerNextHopArp -SampleCount $PeerNeighborSampleCount `
                -SampleIntervalSeconds $PeerNeighborSampleIntervalSeconds `
                -SettlingPeriodSeconds $PeerNeighborSettlingPeriodSeconds
        )

        foreach ($service in $services) {
            $healthReport.HealthTest += @(
                Test-SdnServiceState -ServiceName $service
            )
        }

        # enumerate all the tests performed so we can determine if any completed with Warning or FAIL
        # if any of the tests completed with Warning, we will set the aggregate result to Warning
        # if any of the tests completed with FAIL, we will set the aggregate result to FAIL and then break out of the foreach loop
        # we will skip tests with PASS, as that is the default value
        foreach ($test in $healthReport.HealthTest) {
            if ($test.Result -eq 'Warning') {
                $healthReport.Result = $test.Result
            }
            elseif ($test.Result -eq 'FAIL') {
                $healthReport.Result = $test.Result
                break
            }
            elseif ($test.Result -eq 'UNKNOWN' -and $healthReport.Result -eq 'PASS') {
                $healthReport.Result = 'UNKNOWN'
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $healthReport.Result = 'FAIL'
    }

    return ( $healthReport )
}

function Test-SdnGatewayIPv4PrefixMatch {
    param (
        [Parameter(Mandatory = $true)]
        [string]$IPAddress,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPrefix
    )

    if ($DestinationPrefix -notmatch '^(.+)/([0-9]{1,2})$') {
        return $false
    }

    try {
        $address = [System.Net.IPAddress]::Parse($IPAddress)
        $network = [System.Net.IPAddress]::Parse($Matches[1])
        $prefixLength = [int]$Matches[2]
    }
    catch {
        return $false
    }

    if ($address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
        $network.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
        $prefixLength -lt 0 -or $prefixLength -gt 32) {
        return $false
    }

    $addressBytes = $address.GetAddressBytes()
    $networkBytes = $network.GetAddressBytes()
    for ($index = 0; $index -lt 4; $index++) {
        $bitsRemaining = $prefixLength - ($index * 8)
        if ($bitsRemaining -le 0) {
            break
        }

        $mask = if ($bitsRemaining -ge 8) { 255 } else { [int](256 - [math]::Pow(2, 8 - $bitsRemaining)) }
        if (($addressBytes[$index] -band $mask) -ne ($networkBytes[$index] -band $mask)) {
            return $false
        }
    }

    return $true
}

function Select-SdnGatewayIPv4Route {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$PeerIPAddress,

        [Parameter(Mandatory = $true)]
        [int]$CompartmentId,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Routes,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$IPInterfaces
    )

    try {
        $peerAddress = [System.Net.IPAddress]::Parse($PeerIPAddress)
        if ($peerAddress.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
            throw 'The peer address is not IPv4.'
        }
    }
    catch {
        return [PSCustomObject]@{
            Status = 'Unknown'
            ReasonCode = 'InvalidPeerAddress'
            SelectedRoute = $null
            SelectedInterface = $null
            CandidatePaths = @()
        }
    }

    $matchingRoutes = @()
    foreach ($route in $Routes) {
        if ($null -ne $route.CompartmentId -and [int]$route.CompartmentId -ne $CompartmentId) {
            continue
        }

        $prefixLength = -1
        if ($route.DestinationPrefix -match '/([0-9]{1,2})$') {
            $prefixLength = [int]$Matches[1]
        }
        if ($prefixLength -lt 0 -or $prefixLength -gt 32 -or
            -not (Test-SdnGatewayIPv4PrefixMatch -IPAddress $PeerIPAddress -DestinationPrefix $route.DestinationPrefix)) {
            continue
        }

        $matchingRoutes += [PSCustomObject]@{
            Route = $route
            PrefixLength = $prefixLength
        }
    }

    if ($matchingRoutes.Count -eq 0) {
        return [PSCustomObject]@{
            Status = 'RouteMissing'
            ReasonCode = 'RouteMissing'
            SelectedRoute = $null
            SelectedInterface = $null
            CandidatePaths = @()
        }
    }

    $matchingPaths = @()
    $uncertainRoutes = @()
    foreach ($matchingRoute in $matchingRoutes) {
        $route = $matchingRoute.Route
        $routeState = [string]$route.State
        $routeStateUsable = $routeState -notin @('Dead', 'Invalid', 'Unreachable')
        $routeMetric = 0
        if ($null -ne $route.RouteMetric) {
            $routeMetric = [int]$route.RouteMetric
        }
        $interfaces = @(
            $IPInterfaces | Where-Object {
                [int]$_.InterfaceIndex -eq [int]$route.InterfaceIndex -and
                ($null -eq $_.CompartmentId -or [int]$_.CompartmentId -eq $CompartmentId) -and
                ($_.AddressFamily -eq 'IPv4' -or $null -eq $_.AddressFamily)
            }
        )
        if ($interfaces.Count -eq 0) {
            # A route whose state is already known to be unusable cannot win, even without its interface.
            if ($routeStateUsable) {
                $uncertainRoutes += [PSCustomObject]@{
                    Route = $route
                    DestinationPrefix = [string]$route.DestinationPrefix
                    NextHop = [string]$route.NextHop
                    InterfaceIndex = [int]$route.InterfaceIndex
                    RouteMetric = $route.RouteMetric
                    InterfaceMetric = $null
                    EffectiveMetric = $null
                    MinimumEffectiveMetric = $routeMetric
                    PrefixLength = $matchingRoute.PrefixLength
                    Eligible = $null
                    ConnectionState = $null
                    RouteState = $routeState
                    AssociationStatus = 'InterfaceUnavailable'
                }
            }
            continue
        }
        foreach ($ipInterface in $interfaces) {
            $connectionState = [string]$ipInterface.ConnectionState
            $interfaceMetric = 0
            if ($null -ne $ipInterface.InterfaceMetric) {
                $interfaceMetric = [int]$ipInterface.InterfaceMetric
            }

            $matchingPaths += [PSCustomObject]@{
                Route = $route
                Interface = $ipInterface
                DestinationPrefix = [string]$route.DestinationPrefix
                NextHop = [string]$route.NextHop
                InterfaceIndex = [int]$route.InterfaceIndex
                RouteMetric = $routeMetric
                InterfaceMetric = $interfaceMetric
                EffectiveMetric = $routeMetric + $interfaceMetric
                PrefixLength = $matchingRoute.PrefixLength
                Eligible = $routeStateUsable -and $connectionState -notin @('Disconnected', 'Down')
                ConnectionState = $connectionState
                RouteState = $routeState
            }
        }
    }

    $eligiblePaths = @($matchingPaths | Where-Object { $_.Eligible })
    if ($eligiblePaths.Count -eq 0) {
        if ($uncertainRoutes.Count -gt 0) {
            return [PSCustomObject]@{
                Status = 'Unknown'
                ReasonCode = 'RouteInterfaceAssociationUnavailable'
                SelectedRoute = $null
                SelectedInterface = $null
                CandidatePaths = @($matchingPaths) + @($uncertainRoutes)
            }
        }
        return [PSCustomObject]@{
            Status = 'Unknown'
            ReasonCode = 'NoUsableRoute'
            SelectedRoute = $null
            SelectedInterface = $null
            CandidatePaths = @($matchingPaths)
        }
    }

    $longestPrefix = ($eligiblePaths | Measure-Object -Property PrefixLength -Maximum).Maximum
    $bestPrefixPaths = @($eligiblePaths | Where-Object { $_.PrefixLength -eq $longestPrefix })
    $bestMetric = ($bestPrefixPaths | Measure-Object -Property EffectiveMetric -Minimum).Minimum
    $bestPaths = @($bestPrefixPaths | Where-Object { $_.EffectiveMetric -eq $bestMetric })

    # An unassociated route's interface metric is unknown, so its route metric is the lowest defensible bound.
    $competingUncertainRoutes = @(
        $uncertainRoutes | Where-Object {
            $_.PrefixLength -gt $longestPrefix -or
            ($_.PrefixLength -eq $longestPrefix -and $_.MinimumEffectiveMetric -le $bestMetric)
        }
    )
    if ($competingUncertainRoutes.Count -gt 0) {
        return [PSCustomObject]@{
            Status = 'Unknown'
            ReasonCode = 'RouteInterfaceAssociationUnavailable'
            SelectedRoute = $null
            SelectedInterface = $null
            CandidatePaths = @($bestPaths) + @($competingUncertainRoutes)
        }
    }

    $distinctPaths = @($bestPaths | Group-Object {
            '{0}|{1}|{2}' -f $_.InterfaceIndex, $_.NextHop, $_.DestinationPrefix
        } | ForEach-Object { $_.Group[0] })
    if ($distinctPaths.Count -ne 1) {
        return [PSCustomObject]@{
            Status = 'Ambiguous'
            ReasonCode = 'EqualPreferenceRoutes'
            SelectedRoute = $null
            SelectedInterface = $null
            CandidatePaths = $distinctPaths
        }
    }

    return [PSCustomObject]@{
        Status = 'Selected'
        ReasonCode = 'Selected'
        SelectedRoute = $distinctPaths[0].Route
        SelectedInterface = $distinctPaths[0].Interface
        CandidatePaths = $bestPaths
    }
}

function Get-SdnGatewayArpPathClassification {
    param (
        [Parameter(Mandatory = $true)]
        [object]$IPInterface,

        [Parameter(Mandatory = $false)]
        [object]$NetAdapter
    )

    $neighborDiscoverySupported = $IPInterface.NeighborDiscoverySupported
    if ($neighborDiscoverySupported -is [bool] -and -not $neighborDiscoverySupported) {
        return 'NotApplicable'
    }
    if ([string]$neighborDiscoverySupported -match '^(No|False|Disabled|0)$') {
        return 'NotApplicable'
    }

    $protocolType = [string]$IPInterface.ProtocolIFType
    if ($protocolType -match '^(23|24|131|Ppp|SoftwareLoopback|Tunnel)$') {
        return 'NotApplicable'
    }

    $mediaType = $null
    if ($null -ne $NetAdapter) {
        $mediaType = [string]$NetAdapter.MediaType
        if ($mediaType -match '(Tunnel|Wide Area|WAN|Loopback)') {
            return 'NotApplicable'
        }
    }

    $isEthernet = $protocolType -match '^(6|EthernetCsmacd|Ethernet)$' -or $mediaType -eq '802.3'
    if ($isEthernet -and [string]$neighborDiscoverySupported -match '^(Yes|True|Enabled|1)$') {
        return 'EthernetArp'
    }

    return 'Unknown'
}

function Test-SdnGatewayPeerNextHopArp {
    [CmdletBinding()]
    param (
        [ValidateRange(1, 5)]
        [int]$SampleCount = 3,

        [ValidateRange(0, 10)]
        [int]$SampleIntervalSeconds = 2,

        [ValidateRange(0, 10)]
        [int]$SettlingPeriodSeconds = 2
    )

    $sdnHealthTest = New-SdnHealthTest
    $peerResults = @()
    $collectionErrors = @()
    $domainInventory = @()
    $compartments = @()
    $peers = @()
    $domainEnumerationComplete = $true
    $peerEnumerationComplete = $true

    foreach ($provider in @('Get-RemoteAccessRoutingDomain', 'Get-GatewayRoutingDomain')) {
        if ($provider -eq 'Get-GatewayRoutingDomain' -and
            -not (Get-Command -Name $provider -ErrorAction SilentlyContinue)) {
            continue
        }

        try {
            if ($provider -eq 'Get-RemoteAccessRoutingDomain') {
                $domains = @(Get-RemoteAccessRoutingDomain -ErrorAction Stop)
            }
            else {
                $domains = @(Get-GatewayRoutingDomain -ErrorAction Stop)
            }
            foreach ($domain in $domains) {
                if ($null -eq $domain.RoutingDomain) {
                    continue
                }

                $domainStatus = $null
                if ($provider -eq 'Get-RemoteAccessRoutingDomain' -and
                    $null -ne $domain.PSObject.Properties['RoutingStatus']) {
                    $domainStatus = [string]$domain.RoutingStatus
                }
                elseif ($provider -eq 'Get-GatewayRoutingDomain') {
                    foreach ($statusProperty in @('OperationalStatus', 'Status', 'RoutingStatus')) {
                        if ($null -ne $domain.PSObject.Properties[$statusProperty]) {
                            $domainStatus = [string]$domain.$statusProperty
                            break
                        }
                    }
                }

                $domainInventory += [PSCustomObject]@{
                    RoutingDomain = [string]$domain.RoutingDomain
                    RoutingDomainID = [string]$domain.RoutingDomainID
                    RoutingStatus = $domainStatus
                    DomainProvider = $provider
                }
            }
        }
        catch {
            $_ | Trace-Exception
            $_ | Write-Error -ErrorAction Continue
            $collectionErrors += [PSCustomObject]@{
                Step = $provider
                Error = $_.Exception.Message
            }
            if ($provider -eq 'Get-RemoteAccessRoutingDomain') {
                $domainEnumerationComplete = $false
            }
        }
    }

    $domainInventory = @(
        $domainInventory | Group-Object {
            $domainGuid = [guid]::Empty
            $domainId = if ([guid]::TryParse($_.RoutingDomainID, [ref]$domainGuid)) { $domainGuid.ToString() } else { $_.RoutingDomainID }
            '{0}|{1}' -f $_.RoutingDomain.ToLowerInvariant(), $domainId
        } | ForEach-Object {
            $domain = $_.Group[0]
            $domain.DomainProvider = (@($_.Group.DomainProvider | Sort-Object -Unique) -join ',')
            $domain
        }
    )

    try {
        $compartments = @(Get-NetCompartment -ErrorAction Stop)
    }
    catch {
        $_ | Trace-Exception
        $_ | Write-Error -ErrorAction Continue
        $collectionErrors += [PSCustomObject]@{
            Step = 'Get-NetCompartment'
            Error = $_.Exception.Message
        }
    }

    try {
        $bgpCommand = Get-Command -Name Get-BgpPeer -ErrorAction Stop
        $allDomainsQuerySucceeded = $false
        if ($bgpCommand.Parameters.ContainsKey('AllRoutingDomains')) {
            try {
                $peers = @(Get-BgpPeer -AllRoutingDomains -ErrorAction Stop)
                $allDomainsQuerySucceeded = $true
            }
            catch {
                if ($domainInventory.Count -eq 0) {
                    $_ | Trace-Exception
                    $_ | Write-Error -ErrorAction Continue
                    $peerEnumerationComplete = $false
                    $collectionErrors += [PSCustomObject]@{
                        Step = 'Get-BgpPeer'
                        Error = $_.Exception.Message
                    }
                }
            }
        }

        if (-not $allDomainsQuerySucceeded) {
            if ($domainInventory.Count -eq 0) {
                $peerEnumerationComplete = $false
            }
            foreach ($domain in $domainInventory) {
                try {
                    $peers += @(Get-BgpPeer -RoutingDomain $domain.RoutingDomain -ErrorAction Stop)
                }
                catch {
                    $_ | Trace-Exception
                    $_ | Write-Error -ErrorAction Continue
                    $peerEnumerationComplete = $false
                    $collectionErrors += [PSCustomObject]@{
                        Step = 'Get-BgpPeer'
                        RoutingDomain = $domain.RoutingDomain
                        Error = $_.Exception.Message
                    }
                }
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $_ | Write-Error -ErrorAction Continue
        $peerEnumerationComplete = $false
        $collectionErrors += [PSCustomObject]@{
            Step = 'Get-BgpPeer'
            Error = $_.Exception.Message
        }
    }

    if ($peers.Count -eq 0) {
        if ($domainEnumerationComplete -and $peerEnumerationComplete -and $collectionErrors.Count -eq 0) {
            $sdnHealthTest.Result = 'UNKNOWN'
            $sdnHealthTest.Properties = @(
                [PSCustomObject]@{
                    ComputerName = $env:COMPUTERNAME
                    Result = 'UNKNOWN'
                    ReasonCode = 'NotApplicable'
                    Coverage = 'No locally configured BGP peers were found.'
                    CollectionErrors = @()
                }
            )
        }
        else {
            $sdnHealthTest.Result = 'UNKNOWN'
            $sdnHealthTest.Properties = @(
                [PSCustomObject]@{
                    ComputerName = $env:COMPUTERNAME
                    Result = 'UNKNOWN'
                    ReasonCode = 'PeerDiscoveryIncomplete'
                    Coverage = 'BGP peer discovery did not complete; no-peer coverage cannot be confirmed.'
                    CollectionErrors = $collectionErrors
                }
            )
        }
        return $sdnHealthTest
    }

    $peerStates = @()
    foreach ($peer in $peers) {
        $record = [ordered]@{
            ComputerName = $env:COMPUTERNAME
            RoutingDomain = [string]$peer.RoutingDomain
            RoutingDomainID = $null
            DomainProvider = $null
            RoutingStatus = $null
            CompartmentId = $null
            CompartmentGuid = $null
            DomainMappingStatus = 'Unknown'
            PeerName = [string]$peer.PeerName
            PeerIPAddress = [string]$peer.PeerIPAddress
            BgpLocalIPAddress = [string]$peer.LocalIPAddress
            BgpLocalInterfaceIndex = $null
            BgpLocalInterfaceAlias = $null
            PeerConnectivityStatus = [string]$peer.ConnectivityStatus
            PeerConnectivityStatusAtVerdict = $null
            RoutingStatusAtVerdict = $null
            DestinationPrefix = $null
            RouteNextHop = $null
            RouteMetric = $null
            InterfaceMetric = $null
            RouteSelectionStatus = 'Unknown'
            CandidatePaths = @()
            InterfaceIndex = $null
            InterfaceAlias = $null
            InterfaceConnectionState = $null
            NeighborTargetIPAddress = $null
            NeighborTargetKind = $null
            NeighborState = $null
            LinkLayerAddress = $null
            EgressSourceAddresses = @()
            SampleHistoryUtc = @()
            Result = 'UNKNOWN'
            ReasonCode = 'Unknown'
            Finding = $null
            Confidence = 'Local gateway state only; this test does not identify a switch, physical port, or packet-drop location.'
            CollectionErrors = @()
        }
        $peerState = @{
            Peer = $peer
            Record = $record
            CompartmentId = $null
            Domain = $null
            DomainExpectedActive = $false
            Prepared = $false
            Sampling = $false
            PathKey = $null
            RouteKey = $null
            SampleRecords = @()
            RouteFailure = $null
            PathChanged = $false
            CollectionFailed = $false
            IncludeCollectionErrors = $false
        }
        $peerStates += $peerState

        try {
            $parsedPeer = [System.Net.IPAddress]::Parse($peer.PeerIPAddress)
            if ($parsedPeer.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
                $record.Result = 'NotApplicable'
                $record.ReasonCode = 'IPv6OutsideScope'
                continue
            }

            $matchingDomains = @(
                $domainInventory | Where-Object {
                    $_.RoutingDomain -ieq [string]$peer.RoutingDomain
                }
            )
            if ($matchingDomains.Count -ne 1) {
                $record.ReasonCode = 'RoutingDomainUnknownOrAmbiguous'
                $record.CollectionErrors += "The peer did not map to exactly one local routing domain."
                continue
            }

            $domain = $matchingDomains[0]
            $record.RoutingDomainID = $domain.RoutingDomainID
            $record.DomainProvider = $domain.DomainProvider
            $record.RoutingStatus = $domain.RoutingStatus
            $guid = [guid]::Empty
            if (-not [guid]::TryParse($domain.RoutingDomainID, [ref]$guid)) {
                $record.ReasonCode = 'RoutingDomainCompartmentIdUnavailable'
                $record.CollectionErrors += 'The local routing-domain identifier is not a GUID.'
                continue
            }

            $matchingCompartments = @(
                $compartments | Where-Object {
                    $compartmentGuid = [guid]::Empty
                    [guid]::TryParse([string]$_.CompartmentGuid, [ref]$compartmentGuid) -and
                    $compartmentGuid -eq $guid
                }
            )
            if ($matchingCompartments.Count -ne 1) {
                $record.ReasonCode = 'CompartmentMappingUnknownOrAmbiguous'
                $record.CollectionErrors += 'The routing domain did not map to exactly one local network compartment.'
                continue
            }

            $compartment = $matchingCompartments[0]
            $record.CompartmentId = [int]$compartment.CompartmentId
            $record.CompartmentGuid = [string]$compartment.CompartmentGuid
            $record.DomainMappingStatus = 'MappedByGuid'

            $sourceAddresses = @(
                Get-NetIPAddress -IPAddress $peer.LocalIPAddress -IncludeAllCompartments -ErrorAction Stop
            )
            $sourceInterfaces = @()
            foreach ($sourceAddress in $sourceAddresses) {
                $sourceInterfaces += @(
                    Get-NetIPInterface -AssociatedIPAddress $sourceAddress -IncludeAllCompartments -ErrorAction Stop |
                        Where-Object { [int]$_.CompartmentId -eq [int]$compartment.CompartmentId }
                )
            }
            $sourceInterfaces = @($sourceInterfaces | Sort-Object InterfaceIndex -Unique)
            if ($sourceInterfaces.Count -ne 1) {
                $record.ReasonCode = 'BgpSourceCompartmentUnknownOrAmbiguous'
                $record.CollectionErrors += 'The BGP source address did not map to exactly one interface in the routing-domain compartment.'
                continue
            }
            $record.BgpLocalInterfaceIndex = [int]$sourceInterfaces[0].InterfaceIndex
            $record.BgpLocalInterfaceAlias = [string]$sourceInterfaces[0].InterfaceAlias

            if ($domain.RoutingStatus -match 'Stopped|Disabled|Passive' -or $peer.OperationMode -match 'Passive') {
                $record.Result = 'NotApplicable'
                $record.ReasonCode = 'PeerOrDomainNotExpectedToConnect'
                continue
            }

            $peerState.CompartmentId = [int]$compartment.CompartmentId
            $peerState.Domain = $domain
            $peerState.DomainExpectedActive = $domain.RoutingStatus -match 'Enabled|Started|Running|Active'
            $peerState.Prepared = $true
            $peerState.Sampling = $true
        }
        catch {
            $_ | Trace-Exception
            $_ | Write-Error -ErrorAction Continue
            $record.Result = 'UNKNOWN'
            $record.ReasonCode = 'CollectionError'
            $record.CollectionErrors += $_.Exception.Message
            $peerState.IncludeCollectionErrors = $true
        }
    }

    # All peers share one settling delay and one interval per subsequent round. Neighbor observations are shared
    # only within a round and only between peers whose selected path uses the same compartment, interface and target.
    for ($sampleIndex = 0; $sampleIndex -lt $SampleCount; $sampleIndex++) {
        $activeStates = @($peerStates | Where-Object { $_.Sampling })
        if ($activeStates.Count -eq 0) {
            break
        }

        if ($sampleIndex -eq 0) {
            if ($SettlingPeriodSeconds -gt 0) {
                Start-Sleep -Seconds $SettlingPeriodSeconds
            }
        }
        elseif ($SampleIntervalSeconds -gt 0) {
            Start-Sleep -Seconds $SampleIntervalSeconds
        }

        $neighborObservations = @{}
        $compartmentInventories = @{}
        foreach ($peerState in $activeStates) {
            $peer = $peerState.Peer
            $record = $peerState.Record
            $compartmentId = $peerState.CompartmentId
            try {
                # Inventories are shared by peers in the same compartment within a round and refreshed every round.
                if (-not $compartmentInventories.ContainsKey($compartmentId)) {
                    try {
                        $compartmentInventories[$compartmentId] = @{
                            Routes = @(
                                Get-NetRoute -AddressFamily IPv4 -CompartmentId $compartmentId `
                                    -PolicyStore ActiveStore -ErrorAction Stop
                            )
                            IPInterfaces = @(
                                Get-NetIPInterface -AddressFamily IPv4 -CompartmentId $compartmentId -ErrorAction Stop
                            )
                            Error = $null
                        }
                    }
                    catch {
                        $_ | Trace-Exception
                        $_ | Write-Error -ErrorAction Continue
                        $compartmentInventories[$compartmentId] = @{ Routes = @(); IPInterfaces = @(); Error = $_.Exception.Message }
                    }
                }
                $inventory = $compartmentInventories[$compartmentId]
                if ($null -ne $inventory.Error) {
                    $record.CollectionErrors += $inventory.Error
                    $peerState.CollectionFailed = $true
                    $peerState.Sampling = $false
                    continue
                }

                $selection = Select-SdnGatewayIPv4Route -PeerIPAddress $peer.PeerIPAddress `
                    -CompartmentId $compartmentId -Routes $inventory.Routes -IPInterfaces $inventory.IPInterfaces
                $record.RouteSelectionStatus = $selection.Status
                $record.CandidatePaths = $selection.CandidatePaths

                if ($selection.Status -ne 'Selected') {
                    # A route that was selected in an earlier round and is no longer selectable is a changed association.
                    if ($null -ne $peerState.RouteKey) {
                        $peerState.PathChanged = $true
                    }
                    else {
                        $peerState.RouteFailure = [string]$selection.ReasonCode
                    }
                    $peerState.Sampling = $false
                    continue
                }

                $route = $selection.SelectedRoute
                $egressInterfaces = @(
                    Get-NetIPInterface -AssociatedRoute $route -IncludeAllCompartments -ErrorAction Stop |
                        Where-Object { [int]$_.CompartmentId -eq $compartmentId }
                )
                if ($egressInterfaces.Count -ne 1 -or
                    [int]$egressInterfaces[0].InterfaceIndex -ne [int]$route.InterfaceIndex) {
                    $peerState.RouteFailure = 'EgressInterfaceUnknownOrAmbiguous'
                    $peerState.Sampling = $false
                    continue
                }
                $egressInterface = $egressInterfaces[0]
                $nextHop = [string]$route.NextHop
                [System.Net.IPAddress]$nextHopAddress = $null
                if (-not [System.Net.IPAddress]::TryParse($nextHop, [ref]$nextHopAddress)) {
                    $peerState.RouteFailure = 'InvalidRouteNextHop'
                    $peerState.Sampling = $false
                    continue
                }
                if ($nextHop -eq '0.0.0.0') {
                    $arpTarget = [string]$peer.PeerIPAddress
                    $targetKind = 'OnLinkPeer'
                }
                else {
                    $arpTarget = $nextHop
                    $targetKind = 'L3NextHop'
                }

                $egressAdapter = $null
                try {
                    $egressAdapter = Get-NetAdapter -InterfaceIndex ([int]$egressInterface.InterfaceIndex) -IncludeHidden -ErrorAction Stop | Select-Object -First 1
                }
                catch {
                    $egressAdapter = $null
                }
                $arpPathClassification = Get-SdnGatewayArpPathClassification -IPInterface $egressInterface -NetAdapter $egressAdapter
                if ($arpPathClassification -eq 'NotApplicable') {
                    $record.Result = 'NotApplicable'
                    $record.ReasonCode = 'PathDoesNotUseEthernetArp'
                    $record.DestinationPrefix = [string]$route.DestinationPrefix
                    $record.RouteNextHop = $nextHop
                    $record.InterfaceIndex = [int]$egressInterface.InterfaceIndex
                    $record.InterfaceAlias = [string]$egressInterface.InterfaceAlias
                    $record.InterfaceConnectionState = [string]$egressInterface.ConnectionState
                    $peerState.Sampling = $false
                    continue
                }
                if ($arpPathClassification -ne 'EthernetArp') {
                    $peerState.RouteFailure = 'InterfaceTypeOrNeighborDiscoveryUnknown'
                    $peerState.Sampling = $false
                    continue
                }

                $currentPathKey = '{0}|{1}|{2}' -f $compartmentId, $egressInterface.InterfaceIndex, $arpTarget
                $currentRouteKey = '{0}|{1}|{2}' -f $route.DestinationPrefix, $nextHop, $egressInterface.InterfaceIndex
                if (($null -ne $peerState.PathKey -and $peerState.PathKey -ne $currentPathKey) -or
                    ($null -ne $peerState.RouteKey -and $peerState.RouteKey -ne $currentRouteKey)) {
                    $peerState.PathChanged = $true
                    $peerState.Sampling = $false
                    continue
                }
                $peerState.PathKey = $currentPathKey
                $peerState.RouteKey = $currentRouteKey

                $record.DestinationPrefix = [string]$route.DestinationPrefix
                $record.RouteNextHop = $nextHop
                $record.RouteMetric = [int]$route.RouteMetric
                $record.InterfaceMetric = [int]$selection.SelectedInterface.InterfaceMetric
                $record.InterfaceIndex = [int]$egressInterface.InterfaceIndex
                $record.InterfaceAlias = [string]$egressInterface.InterfaceAlias
                $record.InterfaceConnectionState = [string]$egressInterface.ConnectionState
                $record.NeighborTargetIPAddress = $arpTarget
                $record.NeighborTargetKind = $targetKind
                $record.EgressSourceAddresses = @(
                    Get-NetIPAddress -AssociatedIPInterface $egressInterface -AddressFamily IPv4 `
                        -IncludeAllCompartments -ErrorAction Stop |
                        Where-Object {
                            $null -eq $_.PSObject.Properties['InterfaceIndex'] -or
                            [int]$_.InterfaceIndex -eq [int]$egressInterface.InterfaceIndex
                        } |
                        ForEach-Object { [string]$_.IPAddress }
                )

                if (-not $neighborObservations.ContainsKey($currentPathKey)) {
                    try {
                        $neighbors = @(
                            Get-NetNeighbor -AssociatedIPInterface $egressInterface -IncludeAllCompartments -ErrorAction Stop |
                                Where-Object { [string]$_.IPAddress -eq $arpTarget }
                        )
                        $sample = [ordered]@{
                            TimestampUtc = [System.DateTime]::UtcNow
                            State = 'NotObserved'
                            LinkLayerAddress = $null
                            ObservationStatus = 'Observed'
                        }
                        if ($neighbors.Count -gt 1) {
                            $sample.State = 'Inconsistent'
                            $sample.ObservationStatus = 'DuplicateNeighborEntries'
                        }
                        elseif ($neighbors.Count -eq 1) {
                            $sample.State = [string]$neighbors[0].State
                            $sample.LinkLayerAddress = [string]$neighbors[0].LinkLayerAddress
                        }
                        $neighborObservations[$currentPathKey] = @{ Sample = [PSCustomObject]$sample; Error = $null }
                    }
                    catch {
                        $_ | Trace-Exception
                        $_ | Write-Error -ErrorAction Continue
                        $neighborObservations[$currentPathKey] = @{ Sample = $null; Error = $_.Exception.Message }
                    }
                }

                $observation = $neighborObservations[$currentPathKey]
                if ($null -ne $observation.Error) {
                    $record.CollectionErrors += $observation.Error
                    $peerState.CollectionFailed = $true
                    $peerState.Sampling = $false
                    continue
                }
                $peerState.SampleRecords += $observation.Sample
            }
            catch {
                $_ | Trace-Exception
                $_ | Write-Error -ErrorAction Continue
                $record.CollectionErrors += $_.Exception.Message
                $peerState.CollectionFailed = $true
                $peerState.Sampling = $false
            }
        }
    }

    foreach ($peerState in $peerStates) {
        $record = $peerState.Record
        $peer = $peerState.Peer
        if ($peerState.Prepared) {
            $sampleRecords = @($peerState.SampleRecords)
            $record.SampleHistoryUtc = $sampleRecords
            $peerState.IncludeCollectionErrors = $true

            if ($peerState.CollectionFailed) {
                $record.Result = 'UNKNOWN'
                $record.ReasonCode = 'CollectionError'
            }
            elseif ($peerState.RouteFailure) {
                $peerState.IncludeCollectionErrors = $false
                if ($peerState.RouteFailure -eq 'RouteMissing') {
                    $record.Result = 'FAIL'
                    $record.ReasonCode = 'RouteMissing'
                }
                else {
                    $record.Result = 'UNKNOWN'
                    $record.ReasonCode = [string]$peerState.RouteFailure
                }
            }
            elseif ($record.Result -eq 'NotApplicable') {
                $peerState.IncludeCollectionErrors = $false
            }
            elseif ($peerState.PathChanged) {
                $peerState.IncludeCollectionErrors = $false
                $record.Result = 'UNKNOWN'
                $record.ReasonCode = 'AssociationChangedDuringSampling'
            }
            elseif ($sampleRecords.Count -eq 0) {
                $record.Result = 'UNKNOWN'
                $record.ReasonCode = 'NeighborNotObserved'
            }
            else {
                $states = @($sampleRecords | ForEach-Object { $_.State })
                $record.NeighborState = $states[-1]
                $record.LinkLayerAddress = $sampleRecords[-1].LinkLayerAddress
                $mac = [string]$record.LinkLayerAddress
                $validMac = $mac -match '^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$'
                if ($validMac) {
                    $firstMacByte = [Convert]::ToInt32($mac.Substring(0, 2), 16)
                    $validMac = (($firstMacByte -band 1) -eq 0) -and $mac -notmatch '^(00[:-]){5}00$'
                }

                $unresolved = @($states | Where-Object { $_ -in @('Incomplete', 'Unreachable') })
                if ($SampleCount -ge 2 -and $sampleRecords.Count -eq $SampleCount -and $unresolved.Count -eq $SampleCount) {
                    $failCandidate = $peerState.DomainExpectedActive -and $peer.ConnectivityStatus -match '^(Disconnected|NotConnected|Connecting|Idle)$'
                    $refreshReason = $null
                    if ($failCandidate) {
                        # Peer and domain state were captured before sampling; confirm both are unchanged before declaring a failure.
                        try {
                            $refreshedPeers = @(
                                Get-BgpPeer -RoutingDomain $peerState.Domain.RoutingDomain -ErrorAction Stop | Where-Object {
                                    [string]$_.PeerName -eq [string]$peer.PeerName -and
                                    [string]$_.PeerIPAddress -eq [string]$peer.PeerIPAddress
                                }
                            )
                            if ($refreshedPeers.Count -ne 1) {
                                $refreshReason = 'PeerStateChangedOrUnavailable'
                            }
                            else {
                                $record.PeerConnectivityStatusAtVerdict = [string]$refreshedPeers[0].ConnectivityStatus
                                if ($refreshedPeers[0].OperationMode -match 'Passive') {
                                    $refreshReason = 'PeerOrDomainStateChangedDuringSampling'
                                }
                            }

                            if ($null -eq $refreshReason) {
                                $domainProviders = @([string]$peerState.Domain.DomainProvider -split ',')
                                if ($domainProviders -contains 'Get-RemoteAccessRoutingDomain') {
                                    $refreshedDomains = @(Get-RemoteAccessRoutingDomain -ErrorAction Stop)
                                    $statusProperties = @('RoutingStatus')
                                }
                                else {
                                    $refreshedDomains = @(Get-GatewayRoutingDomain -ErrorAction Stop)
                                    $statusProperties = @('OperationalStatus', 'Status', 'RoutingStatus')
                                }
                                $refreshedDomains = @($refreshedDomains | Where-Object { [string]$_.RoutingDomain -ieq [string]$peerState.Domain.RoutingDomain })
                                if ($refreshedDomains.Count -ne 1) {
                                    $refreshReason = 'PeerStateChangedOrUnavailable'
                                }
                                else {
                                    foreach ($statusProperty in $statusProperties) {
                                        if ($null -ne $refreshedDomains[0].PSObject.Properties[$statusProperty]) {
                                            $record.RoutingStatusAtVerdict = [string]$refreshedDomains[0].$statusProperty
                                            break
                                        }
                                    }
                                    if ($record.RoutingStatusAtVerdict -notmatch 'Enabled|Started|Running|Active' -or
                                        $record.RoutingStatusAtVerdict -match 'Stopped|Disabled|Passive') {
                                        $refreshReason = 'PeerOrDomainStateChangedDuringSampling'
                                    }
                                }
                            }
                        }
                        catch {
                            $_ | Trace-Exception
                            $_ | Write-Error -ErrorAction Continue
                            $record.CollectionErrors += $_.Exception.Message
                            $refreshReason = 'PeerStateRefreshFailed'
                        }
                    }

                    if ($refreshReason) {
                        $record.Result = 'UNKNOWN'
                        $record.ReasonCode = $refreshReason
                    }
                    elseif ($peer.ConnectivityStatus -ieq 'Connected' -or $record.PeerConnectivityStatusAtVerdict -ieq 'Connected') {
                        $record.Result = 'WARNING'
                        $record.ReasonCode = 'UnresolvedNeighborPeerReportedConnected'
                    }
                    elseif ($failCandidate -and $record.PeerConnectivityStatusAtVerdict -match '^(Disconnected|NotConnected|Connecting|Idle)$') {
                        $record.Result = 'FAIL'
                        $record.ReasonCode = 'PersistentUnresolvedNextHop'
                        $record.Finding = "The selected IPv4 next-hop neighbor for BGP peer $($peer.PeerIPAddress) remains $($record.NeighborState) on interface $($record.InterfaceIndex) in compartment $($record.CompartmentId). This may block peer connectivity; local gateway state does not identify an upstream fault."
                    }
                    else {
                        $record.Result = 'WARNING'
                        $record.ReasonCode = 'UnresolvedNeighborPeerStateUnknown'
                    }
                }
                elseif ($unresolved.Count -gt 0) {
                    $record.Result = 'WARNING'
                    $record.ReasonCode = 'TransientOrMixedUnresolvedNeighbor'
                }
                elseif ($states -contains 'NotObserved') {
                    $record.Result = 'UNKNOWN'
                    $record.ReasonCode = 'NeighborNotObserved'
                }
                elseif (@($states | Where-Object { $_ -in @('Reachable', 'Stale', 'Delay', 'Probe', 'Permanent') }).Count -eq $states.Count -and $validMac) {
                    $record.Result = 'PASS'
                    $record.ReasonCode = 'NeighborHasValidMac'
                }
                else {
                    $record.Result = 'UNKNOWN'
                    $record.ReasonCode = 'NeighborStateOrMacInconsistent'
                }
            }
        }

        if ($peerState.IncludeCollectionErrors -and $collectionErrors.Count -gt 0) {
            $record.CollectionErrors += $collectionErrors
        }
        $peerResults += [PSCustomObject]$record
    }

    $sdnHealthTest.Properties = $peerResults
    $results = @($peerResults | ForEach-Object { $_.Result })
    if ($results -contains 'FAIL') {
        $sdnHealthTest.Result = 'FAIL'
        $sdnHealthTest.Remediation = 'Verify the exact selected egress path and VLAN association. If fault attribution is needed, collect separately authorized outage-time observations at the gateway, host/uplink, and upstream device. This test does not identify a switch or packet-drop location.'
    }
    elseif ($results -contains 'WARNING') {
        $sdnHealthTest.Result = 'WARNING'
        $sdnHealthTest.Remediation = 'Review the peer state and neighbor history. A cached or unresolved neighbor observation alone does not prove an upstream device fault.'
    }
    elseif ($results -contains 'UNKNOWN' -or $results -contains 'NotApplicable' -or $collectionErrors.Count -gt 0) {
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

###################################
#### COMMON HEALTH VALIDATIONS ####
###################################

function Test-SdnNonSelfSignedCertificateInTrustedRootStore {
    <#
    .SYNOPSIS
        Validate the Cert in Host's Root CA Store to detect if any Non Root Cert exist
    #>

    [CmdletBinding()]
    param ()

    $sdnHealthTest = New-SdnHealthTest
    $array = @()

    try {
        $rootCerts = Get-ChildItem -Path 'Cert:LocalMachine\Root' | Where-Object { $_.Issuer -ne $_.Subject }
        if ($rootCerts -or $rootCerts.Count -gt 0) {
            $sdnHealthTest.Result = 'WARNING'

            $rootCerts | ForEach-Object {
                $array += [PSCustomObject]@{
                    Thumbprint      = $_.Thumbprint
                    Subject         = $_.Subject
                    FriendlyName    = $_.FriendlyName
                    Issuer          = $_.Issuer
                    NotAfter        = $_.NotAfter
                    NotBefore       = $_.NotBefore
                }
            }

            $sdnHealthTest.Remediation = "Move any non-self-signed certificates out of the Trusted Root Certification Authorities Certificate store and into the Intermediate Certification Authorities Certificate store."
        }

        $sdnHealthTest.Properties = $array
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnServiceState {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [String]$ServiceName
    )

    $sdnHealthTest = New-SdnHealthTest

    try {
        $result = Get-Service -Name $ServiceName -ErrorAction Ignore
        if ($result) {
            $sdnHealthTest.Properties += [PSCustomObject]@{
                ServiceName = $result.Name
                Status      = $result.Status
            }
            if ($result.Status -ine 'Running') {
                switch ($ServiceName) {
                    'SlbHostAgent' { 
                        $sdnHealthTest.Result = 'WARNING' 
                        $sdnHealthTest.Remediation += "Start the '$ServiceName' service if you are using Load Balancing services"
                    }
                    default { 
                        $sdnHealthTest.Result = 'FAIL' 
                        $sdnHealthTest.Remediation += "Start the '$ServiceName' service"
                    }
                }
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnDiagnosticsCleanupTaskEnabled {
    <#
    .SYNOPSIS
        Ensures the scheduled task responsible for etl compression is enabled and running
    #>

    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateSet('FcDiagnostics', 'SDN Diagnostics Task')]
        [String]$TaskName
    )

    $sdnHealthTest = New-SdnHealthTest

    try {
        # check to see if logging is enabled on the registry key
        $isLoggingEnabled = Get-ItemPropertyValue -Path "HKLM:\Software\Microsoft\NetworkController\Sdn\Diagnostics\Parameters" -Name 'IsLoggingEnabled' -ErrorAction Ignore

        # in this scenario, logging is currently disabled so scheduled task will not be available
        if ($isLoggingEnabled ) {
            try {
                $result = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
                if ($result.State -ieq 'Disabled') {
                    $sdnHealthTest.Result = 'WARNING'
                    $sdnHealthTest.Remediation += "Use 'Repair-SdnDiagnosticsScheduledTask -TaskName $TaskName'."
                }
            }
            catch {
                $_ | Trace-Exception
                $sdnHealthTest.Result = 'FAIL'
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnNetworkControllerApiNameResolution {
    <#
    .SYNOPSIS
        Validates that the Network Controller API is resolvable via DNS
    #>

    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [String]$Endpoint
    )

    $sdnHealthTest = New-SdnHealthTest
    $array = @()

    try {
        # check to see if the Uri is an IP address or a DNS name
        # if it is a DNS name, we need to ensure that it is resolvable
        # if it is an IP address, we can skip the DNS resolution check
        $isIpAddress = [System.Net.IPAddress]::TryParse($Endpoint, [ref]$null)
        if (-NOT $isIpAddress) {
            $dnsServers = (Get-DnsClientServerAddress).ServerAddresses | Sort-Object -Unique
            $dnsServers = $dnsServers | Where-Object {
                $_ -ne '::1' -and                     # Exclude loopback
                $_ -ne '::' -and                      # Exclude unspecified
                $_ -notmatch '^fe80:' -and            # Exclude link-local
                $_ -notmatch '^fec0:' -and            # Exclude deprecated site-local
                $_ -notmatch '^ff'
            }

            if ($dnsServers.Count -eq 0) {
                $sdnHealthTest.Result = 'FAIL'
                $sdnHealthTest.Remediation = "No DNS servers are configured on $env:COMPUTERNAME. Ensure that DNS server(s) are configured and reachable."
            }
            else {
                $dnsFailures = $dnsServers | ForEach-Object {
                    $dnsServer = $_
                    try {
                        $result = Resolve-DnsName -Name $Endpoint -Server $dnsServer -ErrorAction Stop
                        $array += $result
                    }
                    catch {
                        $_ | Trace-Exception
                        "Failed to resolve {0} from {1}. Exception: {2}" -f $Endpoint, $dnsServer, $_.Exception.Message
                    }
                }

                if ($dnsFailures) {
                    $sdnHealthTest.Result = 'FAIL'
                    $sdnHealthTest.Remediation += $dnsFailures
                }

                $sdnHealthTest.Properties = $array
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnCertificateExpired {

    $role = $Global:SdnDiagnostics.Config.Role
    $sdnHealthTest = New-SdnHealthTest
    $array = @()

    try {
        foreach ($r in $role) {
            switch ($r) {
                'LoadBalancerMux' {
                    $certificate = Get-SdnMuxCertificate
                }
                'Server' {
                    $certificate = Get-SdnServerCertificate
                }
            }
        }

        if ($certificate) {
            $certificate = $certificate | Where-Object { $_.NotAfter -lt (Get-Date).ToUniversalTime() }
            if ($certificate -or $certificate.Count -gt 0) {
                $sdnHealthTest.Result = 'FAIL'
                $sdnHealthTest.Remediation = "Renew the certificate(s) used for SDN components."

                $certificate | ForEach-Object {
                    $array += [PSCustomObject]@{
                        Thumbprint      = $_.Thumbprint
                        Subject         = $_.Subject
                        FriendlyName    = $_.FriendlyName
                        Issuer          = $_.Issuer
                        NotAfter        = $_.NotAfter
                        NotBefore       = $_.NotBefore
                    }
                }
            }
        }

        $sdnHealthTest.Properties = $array
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnCertificateMultiple {

    $role = $Global:SdnDiagnostics.Config.Role
    $sdnHealthTest = New-SdnHealthTest
    $array = @()

    try {
        foreach ($r in $role) {
            switch ($r) {
                'LoadBalancerMux' {
                    $certificate = Get-SdnMuxCertificate -NetworkControllerOid
                }
                'Server' {
                    $certificate = Get-SdnServerCertificate -NetworkControllerOid
                }
            }
        }

        # if we have multiple certificates, we need to determine if any are extraneous
        # we will presume that the most recently issued certificate is the one we want to keep and if issued by AzureStackCertificationAuthority, we will prioritize that one
        if ($null -ne $certificate -and $certificate.Count -gt 1) {
            if ($certificate.Issuer -contains 'CN=AzureStackCertificationAuthority') {
                $latestCert = $certificate | Where-Object { $_.Issuer -eq 'CN=AzureStackCertificationAuthority' } | Sort-Object -Property NotBefore -Descending | Select-Object -First 1
            }
            else {
                $latestCert = $certificate | Sort-Object -Property NotBefore -Descending | Select-Object -First 1
            }

            $certificate = $certificate | Where-Object { $_.Thumbprint -ne $latestCert.Thumbprint }

            $certificate | ForEach-Object {
                $array += [PSCustomObject]@{
                    Thumbprint      = $_.Thumbprint
                    Subject         = $_.Subject
                    FriendlyName    = $_.FriendlyName
                    Issuer          = $_.Issuer
                    NotAfter        = $_.NotAfter
                    NotBefore       = $_.NotBefore
                }
            }

            $sdnHealthTest.Result = 'WARNING'
            $sdnHealthTest.Remediation = "Examine and cleanup the certificates if no longer needed."
        }

        $sdnHealthTest.Properties = $array
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

###################################
#### SERVER HEALTH VALIDATIONS ####
###################################

function Test-SdnEncapOverhead {
    <#
    .SYNOPSIS
        Validate EncapOverhead configuration on the network adapter
    #>

    [CmdletBinding()]
    param ()

    Confirm-IsServer

    [int]$encapOverheadExpectedValue = 160
    [int]$jumboPacketExpectedValue = 1674 # this is default 1514 MTU + 160 encap overhead
    $sdnHealthTest = New-SdnHealthTest
    $misconfiguredNics = @()

    try {
        # check to see if provider addresses are configured
        # if not, we know that workloads have not been deployed and we can skip this test
        # as none of the settings will be configured
        $providerAddreses = Get-SdnProviderAddress
        if ($null -ieq $providerAddreses -or $providerAddreses.Count -eq 0) {
            return $sdnHealthTest
        }

        $encapOverheadResults = Get-SdnNetAdapterEncapOverheadConfig
        if ($null -eq $encapOverheadResults) {
            # skip generation of fault if we cannot determine status confidently
            $sdnHealthTest.Result = 'FAIL'
        }
        else {
            $encapOverheadResults | ForEach-Object {
                # if encapoverhead is not enabled, this is most commonly due to network adapter firmware or driver
                # recommendations are to update the firmware and driver to the latest version and make sure not using default inbox drivers
                if ($_.EncapOverheadEnabled -eq $false) {

                    # in this scenario, encapoverhead is disabled and we have the expected jumbo packet value
                    # packets will be allowed to traverse the network without being dropped after adding VXLAN/GRE headers
                    if ($_.JumboPacketValue -ge $jumboPacketExpectedValue) {
                        # will not do anything as configuring the jumbo packet is viable workaround if encapoverhead is not supported on the network adapter
                        # this is a PASS scenario
                    }

                    # in this scenario, encapoverhead is disabled and we do not have the expected jumbo packet value
                    # this will result in a failure on the test as it will result in packets being dropped if we exceed default MTU
                    if ($_.JumboPacketValue -lt $jumboPacketExpectedValue) {
                        $sdnHealthTest.Result = 'FAIL'
                        $sdnHealthTest.Remediation += "[$($_.NetAdapterInterfaceDescription)] Ensure the latest firmware and drivers are installed to support EncapOverhead. Configure JumboPacket to $jumboPacketExpectedValue if EncapOverhead is not supported."
                        $misconfiguredNics += [PSCustomObject]@{
                            NetAdapter        = $_.NetAdapterInterfaceDescription
                            EncapOverhead     = $_.EncapOverheadEnabled
                            EncapOverheadValue = $_.EncapOverheadValue
                            JumboPacket       = $_.JumboPacketValue
                        }
                    }
                }

                # in this case, the encapoverhead is enabled but the value is less than the expected value
                if ($_.EncapOverheadEnabled -and $_.EncapOverheadValue -lt $encapOverheadExpectedValue) {
                    $sdnHealthTest.Result = 'FAIL'
                    $sdnHealthTest.Remediation += "[$($_.NetAdapterInterfaceDescription)] Ensure the latest firmware and drivers are installed to support EncapOverhead. Configure JumboPacket to $jumboPacketExpectedValue if EncapOverhead is not supported."
                    $misconfiguredNics += [PSCustomObject]@{
                        NetAdapter        = $_.NetAdapterInterfaceDescription
                        EncapOverhead     = $_.EncapOverheadEnabled
                        EncapOverheadValue = $_.EncapOverheadValue
                        JumboPacket       = $_.JumboPacketValue
                    }
                }
            }
        }

        if ($misconfiguredNics) {
            $sdnHealthTest.Properties = $misconfiguredNics
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-ServerHostId {
    <#
    .SYNOPSIS
        Queries the NCHostAgent HostID registry key value ensure the HostID matches known InstanceID
    #>

    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string[]]$InstanceId
    )

    Confirm-IsServer

    $sdnHealthTest = New-SdnHealthTest
    $regkeyPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\NcHostAgent\Parameters'

    try {
        $regHostId = Get-ItemProperty -Path $regkeyPath -Name 'HostId' -ErrorAction Ignore
        if ($null -ieq $regHostId) {
            $sdnHealthTest.Result = 'FAIL'
        }
        else {
            if ($regHostId.HostId -inotin $InstanceId) {
                $sdnHealthTest.Result = 'FAIL'
                $sdnHealthTest.Remediation += "Update the HostId registry under $regkeyPath to match the correct InstanceId from the NC Servers API."
                $sdnHealthTest.Properties = [PSCustomObject]@{
                    HostID = $regHostId.HostId
                }
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-VfpDuplicateMacAddress {
    [CmdletBinding()]
    param ()

    Confirm-IsServer
    $sdnHealthTest = New-SdnHealthTest

    try {
        $vfpPorts = Get-SdnVfpVmSwitchPort
        $duplicateObjects = $vfpPorts | Where-Object { $_.MACaddress -ne '00-00-00-00-00-00' -and $null -ne $_.MacAddress } | Group-Object -Property MacAddress | Where-Object { $_.Count -ge 2 }
        if ($duplicateObjects) {
            $sdnHealthTest.Result = 'FAIL'

            $duplicateObjects | ForEach-Object {
                $sdnHealthTest.Remediation += "[$($_.Name)] Resolve the duplicate MAC address issue with VFP."
            }
        }

        if ($duplicateObjects) {
            $sdnHealthTest.Properties = $duplicateObjects.Group | ForEach-Object {
                [PSCustomObject]@{
                    PortName   = $_.PortName
                    MacAddress = $_.MACaddress
                    PortState  = $_.PortState
                    NicName    = $_.NicName
                    VMName     = $_.VMName
                }
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-VMNetAdapterDuplicateMacAddress {
    [CmdletBinding()]
    param ()

    Confirm-IsServer
    $sdnHealthTest = New-SdnHealthTest

    try {
        $vmNetAdapters = Get-SdnVMNetworkAdapter -All
        $duplicateObjects = $vmNetAdapters | Group-Object -Property MacAddress | Where-Object { $_.Count -ge 2 }
        if ($duplicateObjects) {
            $sdnHealthTest.Result = 'FAIL'

            $duplicateObjects | ForEach-Object {
                $sdnHealthTest.Remediation += "[$($_.Name)] Resolve the duplicate MAC address issue with VMNetworkAdapters."
            }
        }

        if ($duplicateObjects) {
            $sdnHealthTest.Properties = $duplicateObjects.Group | ForEach-Object {
                [PSCustomObject]@{
                    VMName     = $_.VMName
                    Name       = $_.Name
                    MacAddress = $_.MacAddress
                    Status     = $_.Status
                }
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnProviderNetwork {

    <#
        .SYNOPSIS
            Validate the health of the provider network by pinging the provider addresses.
    #>

    [CmdletBinding()]
    param ()

    Confirm-IsServer
    $sdnHealthTest = New-SdnHealthTest
    $filteredAddressMappings = @()
    $failureType = @()
    $failureDetected = $false

    try {
        # get the provider addresses on the system
        # if there are no provider addresses, we can skip this test
        $localProviderAddress = Get-SdnProviderAddress
        if ($null -ieq $localProviderAddress -or $localProviderAddress.Count -eq 0) {
            return $sdnHealthTest
        }

        # since we are testing the provider network, we need to determine the subnet of the provider addresses
        # as the addressMappings may contain addresses that are not in the same subnet as the provider addresses
        # as we also get a similar type of PACA mapping for internal load balancer mappings
        $subnetMask = Get-SubnetMaskFromCidr -Cidr $localProviderAddress[0].PrefixLength
        $subnet = Get-NetworkSubnetFromIP -IPv4Address $localProviderAddress[0].Address -SubnetMask $subnetMask
        $cidr = "$subnet/$($localProviderAddress[0].PrefixLength)"

        $addressMapping = Get-SdnOvsdbAddressMapping
        if (-NOT ($null -eq $addressMapping -or $addressMapping.Count -eq 0)) {
            $providerAddreses = $addressMapping.ProviderAddress | Sort-Object -Unique
            foreach ($pAddress in $providerAddreses) {
                if (Confirm-IpAddressInCidrRange -IpAddress $pAddress -Cidr $cidr) {
                    $filteredAddressMappings += $pAddress
                }
            }

            $connectivityResults = Test-SdnProviderAddressConnectivity -ProviderAddress $filteredAddressMappings

            foreach ($destination in $connectivityResults) {
                $jumboPacketResult = $destination | Where-Object { $_.BufferSize -gt 1472 }
                $standardPacketResult = $destination | Where-Object { $_.BufferSize -le 1472 }

                if ($destination.Status -ine 'Success') {
                    $failureDetected = $true

                    # if both jumbo and standard icmp tests fails, indicates a failure in the physical network
                    if ($jumboPacketResult.Status -ieq 'Failure' -and $standardPacketResult.Status -ieq 'Failure') {
                        $failureType += 'PhysicalNetworkFailure'
                    }

                    # if standard MTU was success but jumbo MTU was failure, indication that jumbo packets or encap overhead has not been setup and configured
                    # either on the physical nic or within the physical switches between the provider addresses
                    if ($jumboPacketResult.Status -ieq 'Failure' -and $standardPacketResult.Status -ieq 'Success') {
                        $failureType += 'JumboPacketFailure'
                    }
                }
            }
        }

        if ($failureDetected) {
            $sdnHealthTest.Result = 'FAIL'
            if ($failureType -contains 'PhysicalNetworkFailure') {
                $sdnHealthTest.Remediation += "Investigate the Logical Network for connectivity issues. Ensure that ICMP is enabled on both the source and destination addresses."
            }
            elseif ($failureType -contains 'JumboPacketFailure') {
                $sdnHealthTest.Remediation += "Investigate the Logical Network for MTU issues. Ensure the Logical Network supports packets with a minimum MTU of 1660. Work with your network team to verify the MTU settings on the switches."
            }

            # add the failed connectivity results to the properties of the health test
            $sdnHealthTest.Properties = ($connectivityResults | Where-Object { $_.Status -ne 'Success' })
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnHostAgentConnectionStateToApiService {
    <#
        SYNOPSIS
            Validate the health of the Network Controller Host Agent connection to the Network Controller API Service.
    #>

    [CmdletBinding()]
    param()

    Confirm-IsServer
    $sdnHealthTest = New-SdnHealthTest

    try {
        $tcpConnection = Get-NetTCPConnection -RemotePort 6640 -ErrorAction Ignore
        if ($null -eq $tcpConnection -or $tcpConnection.State -ine 'Established') {
            $sdnHealthTest.Result = 'FAIL'
        }

        if ($tcpConnection) {
            if ($tcpConnection.State -ine 'Established') {
                $serviceState = Get-Service -Name NCHostAgent -ErrorAction Stop
                if ($serviceState.Status -ine 'Running') {
                    $sdnHealthTest.Result = 'WARNING'
                    $sdnHealthTest.Remediation += "Ensure the NCHostAgent service is running."
                }
                else {
                    $sdnHealthTest.Result = 'FAIL'
                    $sdnHealthTest.Remediation += "Ensure that Network Controller ApiService is healthy and operational. Investigate and fix TCP / TLS connectivity issues."
                }
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnVfpEnabledVMSwitchMultiple {
    <#
        .SYNOPSIS
            Enumerates the VMSwitches on the system and validates that only one VMSwitch is configured with VFP.
    #>

    [CmdletBinding()]
    param()

    Confirm-IsServer
    $sdnHealthTest = New-SdnHealthTest

    try {
        # return back a list of VMSwitches that are configured with VFP
        # if there are no VMSwitches configured with VFP, this is a failure and it will be handled in the VfpEnabledVMSwitch test
        # if there is more than one VMSwitch configured with VFP, this is a failure as SDN does not support this configuration
        $vmSwitches = Get-SdnVMSwitch -VfpEnabled
        if ($vmSwitches.Count -gt 1) {
            $sdnHealthTest.Result = 'FAIL'
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnVfpEnabledVMSwitch {
    <#
        .SYNOPSIS
            Enumerates the VMSwitches on the system and validates that only one VMSwitch is configured with VFP.
    #>

    [CmdletBinding()]
    param()

    Confirm-IsServer
    $sdnHealthTest = New-SdnHealthTest

    try {
        # return back a list of VMSwitches that are configured with VFP
        # if there are no VMSwitches configured with VFP, this is a failure
        # if there is more than one VMSwitch configured with VFP, while this is a failure it will be handled in the VfpEnabledVMSwitchMultiple test
        $vmSwitches = Get-SdnVMSwitch -VfpEnabled
        if ($vmSwitches.Count -eq 0 -or $null -eq $vmSwitches) {
            $sdnHealthTest.Result = 'FAIL'
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

###################################
###### NC HEALTH VALIDATIONS ######
###################################

function Test-SdnServiceFabricApplicationHealth {
    <#
    .SYNOPSIS
        Validate the health of the Network Controller application within Service Fabric.
    #>

    [CmdletBinding()]
    param ()

    $sdnHealthTest = New-SdnHealthTest

    try {
        $applicationHealth = Get-SdnServiceFabricApplicationHealth -ErrorAction Stop
        if ($applicationHealth.AggregatedHealthState -ine 'Ok') {
            $sdnHealthTest.Result = 'FAIL'
            $sdnHealthTest.Remediation += "Examine the Service Fabric Application Health for Network Controller to determine why the health is not OK."
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnServiceFabricClusterHealth {
    <#
    .SYNOPSIS
        Validate the health of the Network Controller cluster within Service Fabric.
    #>

    [CmdletBinding()]
    param ()

    $sdnHealthTest = New-SdnHealthTest

    try {
        $clusterHealth = Get-SdnServiceFabricClusterHealth -ErrorAction Stop
        if ($clusterHealth.AggregatedHealthState -ine 'Ok') {
            $sdnHealthTest.Result = 'FAIL'
            $sdnHealthTest.Remediation += "Examine the Service Fabric Cluster Health for Network Controller to determine why the health is not OK."
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnServiceFabricNodeStatus {
    <#
    .SYNOPSIS
        Validate the health of the Network Controller nodes within Service Fabric.
    #>

    [CmdletBinding()]
    param ()

    $sdnHealthTest = New-SdnHealthTest

    try {
        $ncNode = Get-SdnServiceFabricNode -NodeName $env:COMPUTERNAME -ErrorAction Stop
        if ($null -eq $ncNode) {
            $sdnHealthTest.Result = 'FAIL'
        }
        else {
            if ($ncNode.NodeStatus -ine 'Up' -or $ncNode.HealthState -ine 'Ok') {
                $sdnHealthTest.Result = 'FAIL'
                $sdnHealthTest.Remediation = 'Examine the Service Fabric Nodes for Network Controller to determine why the node is not Up or Healthy.'
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnResourceConfigurationState {
    <#
    .SYNOPSIS
        Validate that the configurationState of the resources.
    #>

    [CmdletBinding(DefaultParameterSetName = 'RestCredential')]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Resource,

        [Parameter(Mandatory = $true)]
        [string]$ResourceId,

        [Parameter(Mandatory = $true)]
        [ValidateScript({
                if ($_.Scheme -ne "http" -and $_.Scheme -ne "https") {
                    throw New-Object System.FormatException("Parameter is expected to be in http:// or https:// format.")
                }
                return $true
            })]
        [Uri]$NcUri,

        [Parameter(Mandatory = $false, ParameterSetName = 'RestCredential')]
        [System.Management.Automation.PSCredential]
        [System.Management.Automation.Credential()]
        $NcRestCredential = [System.Management.Automation.PSCredential]::Empty,

        [Parameter(Mandatory = $true, ParameterSetName = 'RestCertificate')]
        [X509Certificate]$NcRestCertificate
    )

    $sdnHealthTest = New-SdnHealthTest

    try {
        "Validating configuration state of {0} within {1}" -f $ResourceID, $Resource | Trace-Output -Level:Verbose
        $sdnResource = Get-SdnResource @PSBoundParameters -WarningAction SilentlyContinue

        # if we have a resource that is not in a success state, we will skip validation
        # as we do not expect configurationState to be accurate if provisioningState is not Success
        if ($sdnResource.properties.provisioningState -ine 'Succeeded') {
            return $sdnHealthTest
        }

        # examine the configuration state of the resource and display errors to the screen
        $errorMessages = @()
        switch ($sdnResource.properties.configurationState.Status) {
            'Warning' {
                # if we already have a failure, we will not change the result to warning
                if ($sdnHealthTest.Result -ne 'FAIL') {
                    $sdnHealthTest.Result = 'WARNING'
                }
            }

            'Failure' {
                $sdnHealthTest.Result = 'FAIL'
            }

            'InProgress' {
                # if we already have a failure, we will not change the result to warning
                if ($sdnHealthTest.Result -ne 'FAIL') {
                    $sdnHealthTest.Result = 'WARNING'
                }
            }

            'Uninitialized' {
                # in scenarios where state is redundant, we will not fail the test
                if ($sdnResource.properties.state -ieq 'Redundant') {
                    # do nothing
                }
                else {
                    # if we already have a failure, we will not change the result to warning
                    if ($sdnHealthTest.Result -ne 'FAIL') {
                        $sdnHealthTest.Result = 'WARNING'
                    }
                }
            }

            default {
                # do nothing
            }
        }

        if ($sdnResource.properties.configurationState.detailedInfo) {
            foreach ($detail in $sdnResource.properties.configurationState.detailedInfo) {
                switch ($detail.code) {
                    'Success' {
                        # do nothing
                    }

                    default {
                        $errorMessages += $detail.message
                        try {
                            $errorDetails = Get-HealthData -Property 'ConfigurationStateErrorCodes' -Id $detail.code
                            $sdnHealthTest.Remediation += "[{0}] {1}" -f $sdnResource.resourceRef, $errorDetails.Action
                        }
                        catch {
                            "Unable to locate remediation actions for {0}" -f $detail.code | Trace-Output -Level:Warning
                            $remediationString = "[{0}] Examine the configurationState property to determine why configuration failed." -f $sdnResource.resourceRef
                            $sdnHealthTest.Remediation += $remediationString
                        }
                    }
                }
            }
        }

        $details = [PSCustomObject]@{
            resourceRef        = $sdnResource.resourceRef
            configurationState = $sdnResource.properties.configurationState
        }

        $sdnHealthTest.Properties = $details
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnResourceProvisioningState {
    <#
    .SYNOPSIS
        Validate that the provisioningState of the resources.
    #>

    [CmdletBinding(DefaultParameterSetName = 'RestCredential')]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Resource,

        [Parameter(Mandatory = $true)]
        [string]$ResourceId,

        [Parameter(Mandatory = $true)]
        [ValidateScript({
                if ($_.Scheme -ne "http" -and $_.Scheme -ne "https") {
                    throw New-Object System.FormatException("Parameter is expected to be in http:// or https:// format.")
                }
                return $true
            })]
        [Uri]$NcUri,

        [Parameter(Mandatory = $false, ParameterSetName = 'RestCredential')]
        [System.Management.Automation.PSCredential]
        [System.Management.Automation.Credential()]
        $NcRestCredential = [System.Management.Automation.PSCredential]::Empty,

        [Parameter(Mandatory = $true, ParameterSetName = 'RestCertificate')]
        [X509Certificate]$NcRestCertificate
    )

    $sdnHealthTest = New-SdnHealthTest

    try {
        "Validating provisioning state of {0} in {1}" -f $ResourceId, $Resource | Trace-Output -Level:Verbose

        $sdnResource = Get-SdnResource @PSBoundParameters -WarningAction SilentlyContinue
        switch ($sdnResource.properties.provisioningState) {
            'Failed' {
                $sdnHealthTest.Result = 'FAIL'
                "[$($sdnResource.resourceRef)] is reporting provisioningState: $($sdnResource.properties.provisioningState)" | Trace-Output -Level:Error

                $sdnHealthTest.Remediation += "[$($sdnResource.resourceRef)] Examine the Network Controller logs to determine why provisioning is $($sdnResource.properties.provisioningState)."
            }

            'Updating' {
                # if we already have a failure, we will not change the result to warning
                if ($sdnHealthTest.Result -ne 'FAIL') {
                    $sdnHealthTest.Result = 'WARNING'
                }

                # since we do not know what operations happened prior to this, we will log a warning
                # and ask the user to monitor the provisioningState
                $sdnHealthTest.Remediation += "[$($sdnResource.resourceRef)] is reporting $($sdnResource.properties.provisioningState). Monitor to ensure that provisioningState moves to Succeeded."
            }

            default {
                # DO NOTHING
            }
        }

        $details = [PSCustomObject]@{
            resourceRef       = $sdnResource.resourceRef
            provisioningState = $sdnResource.properties.provisioningState
        }

        $sdnHealthTest.Properties = $details
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnNetworkControllerNodeRestInterface {
    <#
        .SYNOPSIS
            Validates that a Network Adapter on the Network Controller node exists that matches the RestInterface name.
    #>

    [CmdletBinding()]
    param()

    Confirm-IsNetworkController
    if ($Global:SdnDiagnostics.EnvironmentInfo.ClusterConfigType -ieq 'FailoverCluster') {
        throw New-Object System.NotSupportedException("This function is not applicable to Failover Cluster Network Controller.")
    }

    $sdnHealthTest = New-SdnHealthTest
    try {
        $node = Get-SdnNetworkControllerNode -Name $env:COMPUTERNAME -ErrorAction Stop
        $netAdapter = Get-NetAdapter -Name $node.RestInterface -ErrorAction Ignore
        if ($null -eq $netAdapter) {
            $sdnHealthTest.Result = 'FAIL'
            $sdnHealthTest.Remediation += "Ensure that the Network Adapter $($node.RestInterface) exists. Leverage 'Set-NetworkControllerNode to update the -RestInterface if original adapter is not available."
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnEncryptionCertificateIsPresent {
    <#
        .SYNOPSIS
            Validates that the encryption certificate is present on the network controller node.
    #>

    [CmdletBinding()]
    param()

    Confirm-IsNetworkController
    $sdnHealthTest = New-SdnHealthTest

    try {
        switch ($Global:SdnDiagnostics.EnvironmentInfo.ClusterConfigType) {
            'FailoverCluster' {
                $ncResult = Get-SdnNetworkController -ErrorAction Stop
                $certThumbprint = $ncResult.RestCertificateThumbPrint
            }
            'ServiceFabric' {
                $ncClusterSettings = Get-NetworkControllerCluster -ErrorAction Stop
                $certThumbprint = $ncClusterSettings.CredentialEncryptionCertificate.Thumbprint
            }
        }

        $cert = Get-SdnCertificate -Thumbprint $certThumbprint -Path 'Cert:\localmachine\My'
        if ($null -eq $cert) {
            $sdnHealthTest.Result = 'FAIL'
            $sdnHealthTest.Remediation += "Ensure that the encryption certificate $($certThumbprint) for SDN is present in the LocalMachine\My store."
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

###################################
##### MUX HEALTH VALIDATIONS ######
###################################


function Test-SdnMuxConnectionStateToRouter {
    <#
    SYNOPSIS
        Validates the TCP connectivity for BGP endpoint to the routers.
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$RouterIPAddress
    )

    Confirm-IsLoadBalancerMux
    $sdnHealthTest = New-SdnHealthTest

    try {
        foreach ($router in $RouterIPAddress) {
            $tcpConnection = Get-NetTCPConnection -RemotePort 179 -RemoteAddress $router -ErrorAction Ignore
            if ($null -eq $tcpConnection -or $tcpConnection.State -ine 'Established') {
                $sdnHealthTest.Result = 'FAIL'
                $sdnHealthTest.Remediation += "Examine the TCP connectivity for router $router to determine why TCP connection is not established."
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnMuxConnectionStateToSlbManager {
    <#
        SYNOPSIS
        Validates the TCP / TLS connectivity to the SlbManager service.
    #>

    [CmdletBinding()]
    param()

    Confirm-IsLoadBalancerMux
    $sdnHealthTest = New-SdnHealthTest

    try {
        $tcpConnection = Get-NetTCPConnection -LocalPort 8560 -ErrorAction Ignore | Where-Object {$_.LocalAddress -ine "0.0.0.0"}
        if ($null -eq $tcpConnection -or $tcpConnection.State -ine 'Established') {
            $sdnHealthTest.Result = 'FAIL'
            $sdnHealthTest.Remediation += "Move SlbManager service primary role to another node. Examine the TCP / TLS connectivity for the SlbManager service."
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Clear-SdnHealthFault {
    <#
        .SYNOPSIS
            Clears a specific health fault by its unique ID.
        .PARAMETER Id
            The unique ID of the health fault to clear.
        .EXAMPLE
            PS> Get-HealthFault | Format-Table -Property FaultId, FaultType, FaultingObjectUniqueId, FaultingObjectType
            PS> Clear-SdnHealthFault -Id "{79eba061-f88f-4205-bcfa-dc9196ae5338}"
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id
    )

    $currentHealthFaults = Get-HealthFault -ErrorAction Stop
    $fault = $currentHealthFaults | Where-Object { $_.FaultId -eq $Id }
    if ($null -ieq $fault) {
        throw New-Object System.ArgumentException("No health fault found with the specified ID: $Id")
    }

    DeleteFaultById -faultUniqueID $Id
    "Please allow 5 minutes for the fault to be cleared" | Trace-Output -Level:Information
}

###################################
### GATEWAY HEALTH VALIDATIONS ####
###################################

function Test-SdnAdapterPerformanceSetting {
    <#
        .SYNOPSIS
            Validates that the network adapters used for gateway traffic have optimal performance settings configured.
    #>

    [CmdletBinding()]
    param ()

    $sdnHealthTest = New-SdnHealthTest

    $adaptersToRepair = @()
    try {
        $netAdapters = Get-NetAdapter | Where-Object {$_.Name -ieq 'Internal' -or $_.Name -ieq 'External'}
        foreach ($adapter in $netAdapters) {
            $forwardingOptimization = Get-NetAdapterAdvancedProperty -Name $adapter.Name -DisplayName 'Forwarding Optimization' -ErrorAction Ignore
            if ($forwardingOptimization.DisplayValue -ine 'Enabled') {
                $adaptersToRepair += $adapter.Name
            }
        }

        if ($adaptersToRepair.Count -gt 0) {
            $sdnHealthTest.Result = 'WARNING'
            foreach ($adapter in $adaptersToRepair) {
                $sdnHealthTest.Remediation += "Run 'Invoke-SdnRemediationScript -ScriptName 'ConfigureForwardOptimization.ps1' -ArgumentList @{AdapterName='$adapter'; NoRestart=`$false}' on the impacted node to enable Forwarding Optimization."
            }
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}

function Test-SdnGatewayRemoteAccessCimClass {
    <#
        .SYNOPSIS
            Validates that the RemoteAccess CIM class is accessible on the Gateway node.
    #>

    [CmdletBinding()]
    param ()

    $sdnHealthTest = New-SdnHealthTest
    try {
        try {
            $null = Get-CimClass -Namespace 'root/microsoft/windows/remoteaccess' -ClassName 'PS_RemoteAccess' -ErrorAction Stop
        }
        catch {
            $_ | Trace-Exception
            $sdnHealthTest.Result = 'FAIL'
            $sdnHealthTest.Remediation += "Ensure the RemoteAccess role is installed. Run 'Install-WindowsFeature -Name RSAT-RemoteAccess-PowerShell' to install missing WMI class"
        }
    }
    catch {
        $_ | Trace-Exception
        $sdnHealthTest.Result = 'UNKNOWN'
    }

    return $sdnHealthTest
}
