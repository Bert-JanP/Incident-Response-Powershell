

<#
.SYNOPSIS
    Microsoft Entra ID Service Principal Incident Response.

.DESCRIPTION
    Performs an incident response investigation of Microsoft Entra ID
    Service Principals against a predefined list of Indicators of
    Compromise (IOCs).

    The script:
      - Retrieves Service Principal sign-in logs from Microsoft Graph.
      - Checks sign-in source IP addresses against known malicious IPs.
      - Identifies potentially compromised Service Principals.
      - Exports matching sign-in events for forensic investigation.
      - Retrieves Service Principal and associated App Registration details.
      - Enumerates configured API permissions.
      - Retrieves granted application permissions (App Role Assignments).
      - Retrieves delegated OAuth2 permission grants.
      - Retrieves Service Principal and Application owners.
      - Enumerates client secrets and certificates.
      - Identifies Federated Identity Credentials.
      - Highlights credentials created within the last 30 days in RED.
      - Generates JSON and CSV incident response reports.

    All investigation activities are READ-ONLY.
    No credentials, permissions, applications or Service Principals
    are modified or removed.

.NOTES
    Author:
        Bert-Jan Pals

    Required Microsoft Graph Delegated Permissions:
        - AuditLog.Read.All
          Read Service Principal sign-in logs.

        - Application.Read.All
          Read application registrations, Service Principals,
          credentials, API permissions and application role assignments.

        - Directory.Read.All
          Read directory objects, Service Principals and owners.

        - DelegatedPermissionGrant.Read.All
          Read delegated OAuth2 permission grants.

    Administrative Requirements:
        - Admin consent may be required for the requested permissions.
        - The executing account must have appropriate access to
          Microsoft Entra audit and directory information.
        - Audit log access must be enabled and logs must be available
          within the tenant's retention period.

    Credential Limitations:
        - Microsoft Graph does not expose existing client-secret values.
        - Certificate private keys cannot be retrieved.
        - Credential metadata, including key IDs, display names,
          creation dates and expiration dates, is collected.

    Authentication:
        Connects using Microsoft Graph PowerShell interactive
        authentication via Connect-MgGraph.

    Installation:
        Install-Module Microsoft.Graph.Authentication -Scope CurrentUser

    Example:
        .\SPNResponse.ps1

    Example:
        .\SPNResponse.ps1 -Days 90

    Example:
        .\SPNResponse.ps1 -Days 30 -OutputPath "C:\IR\SPN"

    Example:
        .\SPNResponse.ps1 -Days 90 -RecentCredentialDays 30

#>

[CmdletBinding()]
param(
    [Parameter()]
    [ValidateRange(1, 365)]
    [int]$Days = 30,

    [Parameter()]
    [string]$OutputPath = ".\SPN-Incident-Response",

    [Parameter()]
    [ValidateRange(1, 30)]
    [int]$RecentCredentialDays = 30
)

# ---------------------------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------------------------

$ErrorActionPreference = "Stop"

$StartTime = (Get-Date).ToUniversalTime()
$SearchStartTime = $StartTime.AddDays(-$Days)
$CredentialThreshold = $StartTime.AddDays(-$RecentCredentialDays)

$GraphBeta = "https://graph.microsoft.com/beta"
$GraphV1 = "https://graph.microsoft.com/v1.0"

$IOCIPs = @(
    "43.129.162.44"
    "43.132.115.221"
    "43.132.131.52"
    "43.132.192.10"
    "43.132.193.105"
    "43.132.198.185"
    "43.135.15.21"
    "43.135.19.148"
    "43.135.41.35"
    "43.135.87.132"
    "43.154.207.124"
    "43.159.193.195"
    "43.162.132.81"
    "43.162.133.89"
    "43.162.217.241"
    "101.32.72.225"
    "101.32.76.2"
    "101.32.202.214"
    "101.32.207.229"
    "119.28.10.96"
    "124.156.107.54"
    "129.226.67.248"
    "150.109.104.46"
)

# ---------------------------------------------------------------------------
# OUTPUT
# ---------------------------------------------------------------------------

$TimeStamp = Get-Date -Format "yyyyMMdd_HHmmss"
$ReportPath = Join-Path $OutputPath "SPN_IR_$TimeStamp"

New-Item -Path $ReportPath -ItemType Directory -Force | Out-Null

$LogFile = Join-Path $ReportPath "SPNResponse.log"

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO", "SUCCESS", "WARNING", "ERROR", "ALERT")]
        [string]$Level = "INFO"
    )

    $LogMessage = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Level] $Message"

    Add-Content -Path $LogFile -Value $LogMessage

    switch ($Level) {
        "SUCCESS" { Write-Host $LogMessage -ForegroundColor Green }
        "WARNING" { Write-Host $LogMessage -ForegroundColor Yellow }
        "ERROR"   { Write-Host $LogMessage -ForegroundColor Red }
        "ALERT"   { Write-Host $LogMessage -ForegroundColor Red -BackgroundColor Black }
        default   { Write-Host $LogMessage -ForegroundColor Cyan }
    }
}

# ---------------------------------------------------------------------------
# MICROSOFT GRAPH FUNCTIONS
# ---------------------------------------------------------------------------

function Get-GraphCollection {
    <#
        Retrieves all pages of a Microsoft Graph collection.
    #>

    param(
        [Parameter(Mandatory)]
        [string]$Uri
    )

    $Results = [System.Collections.Generic.List[object]]::new()

    do {
        $Response = Invoke-MgGraphRequest `
            -Method GET `
            -Uri $Uri `
            -OutputType PSObject

        if ($Response.value) {
            foreach ($Item in $Response.value) {
                $Results.Add($Item)
            }
        }

        $Uri = $Response.'@odata.nextLink'

    } while ($Uri)

    return $Results.ToArray()
}

function Get-GraphObject {
    param(
        [Parameter(Mandatory)]
        [string]$Uri
    )

    try {
        return Invoke-MgGraphRequest `
            -Method GET `
            -Uri $Uri `
            -OutputType PSObject
    }
    catch {
        Write-Log "Unable to retrieve $Uri : $_" "WARNING"
        return $null
    }
}

# ---------------------------------------------------------------------------
# CONNECT TO MICROSOFT GRAPH
# ---------------------------------------------------------------------------

Write-Log "Starting Service Principal incident response."
Write-Log "Report directory: $ReportPath"
Write-Log "Searching sign-ins from the last $Days days."
Write-Log "IOC count: $($IOCIPs.Count)"

$RequiredScopes = @(
    "AuditLog.Read.All"
    "Application.Read.All"
    "Directory.Read.All"
    "DelegatedPermissionGrant.Read.All"
)

try {
    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
        throw "Microsoft.Graph.Authentication is not installed. Run: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser"
    }

    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

    if (-not (Get-MgContext)) {
        Connect-MgGraph -Scopes $RequiredScopes -NoWelcome
    }

    $Context = Get-MgContext

    if (-not $Context) {
        throw "Microsoft Graph authentication failed."
    }

    Write-Log "Connected to Microsoft Graph." "SUCCESS"
    Write-Log "Tenant ID: $($Context.TenantId)"
    Write-Log "Account: $($Context.Account)"

}
catch {
    Write-Log "Microsoft Graph connection failed: $_" "ERROR"
    throw
}

# ---------------------------------------------------------------------------
# GET SERVICE PRINCIPAL SIGN-IN LOGS
# ---------------------------------------------------------------------------

Write-Log "Retrieving Service Principal sign-in events."

$StartISO = $SearchStartTime.ToString("yyyy-MM-ddTHH:mm:ssZ")

$Filter = "createdDateTime ge $StartISO and signInEventTypes/any(t:t eq 'servicePrincipal')"

$EncodedFilter = [uri]::EscapeDataString($Filter)

$SignInUri = "$GraphBeta/auditLogs/signIns?`$filter=$EncodedFilter&`$top=1000"

try {
    $AllSignIns = @(Get-GraphCollection -Uri $SignInUri)

    Write-Log "Retrieved $($AllSignIns.Count) Service Principal sign-in events." "SUCCESS"
}
catch {
    Write-Log "Failed to retrieve Service Principal sign-ins: $_" "ERROR"
    throw
}

# Preserve all retrieved logs for forensic reference.
$AllSignIns |
    ConvertTo-Json -Depth 20 |
    Set-Content -Path (Join-Path $ReportPath "All_ServicePrincipal_SignIns.json") -Encoding UTF8

# ---------------------------------------------------------------------------
# IOC MATCHING
# ---------------------------------------------------------------------------

Write-Log "Checking sign-in IP addresses against IOC list."

$MatchedSignIns = @(
    $AllSignIns | Where-Object {
        $_.ipAddress -and ($IOCIPs -contains $_.ipAddress)
    }
)

if ($MatchedSignIns.Count -eq 0) {

    Write-Log "No matches found for the supplied IOC IP addresses." "SUCCESS"

    $IOCIPs |
        ForEach-Object {
            [PSCustomObject]@{
                IPAddress = $_
                Status    = "No matching sign-in detected"
            }
        } |
        Export-Csv (Join-Path $ReportPath "IOC_Check.csv") -NoTypeInformation

}
else {

    Write-Log "IOC MATCH DETECTED: $($MatchedSignIns.Count) matching sign-in events." "ALERT"

    Write-Log "POTENTIALLY COMPROMISED SERVICE PRINCIPALS IDENTIFIED." "ALERT"

    # Export matching events.
    $MatchedSignIns |
        ConvertTo-Json -Depth 20 |
        Set-Content -Path (Join-Path $ReportPath "IOC_Matching_SignIns.json") -Encoding UTF8

    $MatchedSignIns |
        Select-Object createdDateTime,
            ipAddress,
            appId,
            appDisplayName,
            servicePrincipalId,
            servicePrincipalName,
            resourceDisplayName,
            resourceId,
            correlationId,
            status |
        Export-Csv (Join-Path $ReportPath "IOC_Matching_SignIns.csv") -NoTypeInformation

}

# ---------------------------------------------------------------------------
# IDENTIFY UNIQUE AFFECTED SERVICE PRINCIPALS
# ---------------------------------------------------------------------------

$AffectedSPNs = @(
    $MatchedSignIns |
        Where-Object { $_.servicePrincipalId } |
        Group-Object servicePrincipalId |
        ForEach-Object {
            $_.Group | Select-Object -First 1
        }
)

Write-Log "Unique affected Service Principals: $($AffectedSPNs.Count)"

# ---------------------------------------------------------------------------
# SERVICE PRINCIPAL INVESTIGATION
# ---------------------------------------------------------------------------

$InvestigationResults = [System.Collections.Generic.List[object]]::new()

foreach ($SignIn in $AffectedSPNs) {

    $SPNId = $SignIn.servicePrincipalId
    $AppId = $SignIn.appId

    Write-Host ""
    Write-Host "====================================================" -ForegroundColor Yellow
    Write-Host "POTENTIALLY COMPROMISED SERVICE PRINCIPAL" -ForegroundColor Red
    Write-Host "====================================================" -ForegroundColor Yellow

    Write-Log "Investigating: $($SignIn.servicePrincipalName)" "ALERT"
    Write-Log "Service Principal ID: $SPNId"
    Write-Log "Application ID: $AppId"

    # -----------------------------------------------------------------------
    # SERVICE PRINCIPAL DETAILS
    # -----------------------------------------------------------------------

    $SPN = Get-GraphObject -Uri "$GraphV1/servicePrincipals/$SPNId`?`$select=id,appId,displayName,servicePrincipalType,accountEnabled,createdDateTime,appOwnerOrganizationId,publisherName,verifiedPublisher,passwordCredentials,keyCredentials,oauth2PermissionScopes,appRoles"

    if (-not $SPN) {
        Write-Log "Could not retrieve Service Principal details." "ERROR"
        continue
    }

    # -----------------------------------------------------------------------
    # ASSOCIATED APPLICATION REGISTRATION
    # -----------------------------------------------------------------------

    $Application = $null

    if ($AppId) {

        $AppFilter = [uri]::EscapeDataString("appId eq '$AppId'")

        $AppUri = "$GraphV1/applications?`$filter=$AppFilter&`$select=id,appId,displayName,createdDateTime,signInAudience,requiredResourceAccess,passwordCredentials,keyCredentials,web,spa,publicClient"

        $ApplicationResults = @(Get-GraphCollection -Uri $AppUri)

        if ($ApplicationResults.Count -gt 0) {
            $Application = $ApplicationResults[0]
        }
    }

    # -----------------------------------------------------------------------
    # OWNERS
    # -----------------------------------------------------------------------

    $Owners = @(
        Get-GraphCollection -Uri "$GraphV1/servicePrincipals/$SPNId/owners?`$select=id,displayName,userPrincipalName"
    )

    # -----------------------------------------------------------------------
    # APPLICATION PERMISSIONS - APP ROLE ASSIGNMENTS
    # -----------------------------------------------------------------------

    $AppRoleAssignments = @(
        Get-GraphCollection -Uri "$GraphV1/servicePrincipals/$SPNId/appRoleAssignments"
    )

    $ResolvedAppRoleAssignments = foreach ($Assignment in $AppRoleAssignments) {

        # Retrieve the resource Service Principal
        $ResourceSP = Get-GraphObject -Uri "$GraphV1/servicePrincipals/$($Assignment.resourceId)"

        # Resolve the appRoleId against the resource's appRoles
        $Role = $ResourceSP.appRoles |
            Where-Object { $_.id -eq $Assignment.appRoleId } |
            Select-Object -First 1

        [PSCustomObject]@{
            ApplicationName       = $SPN.displayName
            ApplicationId         = $AppId
            ResourceDisplayName   = $Assignment.resourceDisplayName
            ResourceId            = $Assignment.resourceId
            PermissionName        = if ($Role) { $Role.value } else { "UNKNOWN" }
            PermissionDisplayName = if ($Role) { $Role.displayName } else { "UNKNOWN" }
            AppRoleId             = $Assignment.appRoleId
            PrincipalDisplayName  = $Assignment.principalDisplayName
            PrincipalId           = $Assignment.principalId
            CreatedDateTime       = $Assignment.createdDateTime
        }
    }
    # -----------------------------------------------------------------------
    # DELEGATED PERMISSIONS - OAUTH2 PERMISSION GRANTS
    # -----------------------------------------------------------------------

    $OAuthGrants = @(
        Get-GraphCollection -Uri "$GraphV1/oauth2PermissionGrants?`$filter=clientId eq '$SPNId'"
    )

    # -----------------------------------------------------------------------
    # RECENTLY CREATED SECRETS AND CERTIFICATES
    # -----------------------------------------------------------------------

    $Credentials = @()

    foreach ($Credential in @($SPN.passwordCredentials)) {

        if ($null -ne $Credential) {

            $Created = $Credential.startDateTime
            $IsRecent = $false

            if ($Created) {
                $IsRecent = ([datetime]$Created).ToUniversalTime() -ge $CredentialThreshold
            }

            $Credentials += [PSCustomObject]@{
                ApplicationName = $SPN.displayName
                ApplicationId  = $AppId
                ServicePrincipalId = $SPNId
                CredentialType = "Service Principal Client Secret"
                DisplayName    = $Credential.displayName
                KeyId          = $Credential.keyId
                CreatedDateTime = $Created
                EndDateTime    = $Credential.endDateTime
                RecentlyCreated = $IsRecent
                Risk           = if ($IsRecent) { "HIGH - Created within last $RecentCredentialDays days" } else { "Normal" }
                SecretValue    = "NOT AVAILABLE THROUGH GRAPH"
            }
        }
    }

    foreach ($Credential in @($SPN.keyCredentials)) {

        if ($null -ne $Credential) {

            $Created = $Credential.startDateTime
            $IsRecent = $false

            if ($Created) {
                $IsRecent = ([datetime]$Created).ToUniversalTime() -ge $CredentialThreshold
            }

            $Credentials += [PSCustomObject]@{
                ApplicationName = $SPN.displayName
                ApplicationId  = $AppId
                ServicePrincipalId = $SPNId
                CredentialType = "Service Principal Certificate"
                DisplayName    = $Credential.displayName
                KeyId          = $Credential.keyId
                CreatedDateTime = $Created
                EndDateTime    = $Credential.endDateTime
                RecentlyCreated = $IsRecent
                Risk           = if ($IsRecent) { "HIGH - Created within last $RecentCredentialDays days" } else { "Normal" }
                SecretValue    = "PRIVATE KEY NOT AVAILABLE THROUGH GRAPH"
            }
        }
    }

    if ($Application) {

        foreach ($Credential in @($Application.passwordCredentials)) {

            if ($null -ne $Credential) {

                $Created = $Credential.startDateTime
                $IsRecent = $false

                if ($Created) {
                    $IsRecent = ([datetime]$Created).ToUniversalTime() -ge $CredentialThreshold
                }

                $Credentials += [PSCustomObject]@{
                    ApplicationName = $Application.displayName
                    ApplicationId  = $AppId
                    ServicePrincipalId = $SPNId
                    CredentialType = "Application Client Secret"
                    DisplayName    = $Credential.displayName
                    KeyId          = $Credential.keyId
                    CreatedDateTime = $Created
                    EndDateTime    = $Credential.endDateTime
                    RecentlyCreated = $IsRecent
                    Risk           = if ($IsRecent) { "HIGH - Created within last $RecentCredentialDays days" } else { "Normal" }
                    SecretValue    = "NOT AVAILABLE THROUGH GRAPH"
                }
            }
        }

        foreach ($Credential in @($Application.keyCredentials)) {

            if ($null -ne $Credential) {

                $Created = $Credential.startDateTime
                $IsRecent = $false

                if ($Created) {
                    $IsRecent = ([datetime]$Created).ToUniversalTime() -ge $CredentialThreshold
                }

                $Credentials += [PSCustomObject]@{
                    ApplicationName = $Application.displayName
                    ApplicationId  = $AppId
                    ServicePrincipalId = $SPNId
                    CredentialType = "Application Certificate"
                    DisplayName    = $Credential.displayName
                    KeyId          = $Credential.keyId
                    CreatedDateTime = $Created
                    EndDateTime    = $Credential.endDateTime
                    RecentlyCreated = $IsRecent
                    Risk           = if ($IsRecent) { "HIGH - Created within last $RecentCredentialDays days" } else { "Normal" }
                    SecretValue    = "PRIVATE KEY NOT AVAILABLE THROUGH GRAPH"
                }
            }
        }
    }

    # -----------------------------------------------------------------------
    # REQUIRED API PERMISSIONS - APPLICATION REGISTRATION
    # -----------------------------------------------------------------------

    $RequiredPermissions = @()

    if ($Application) {

        foreach ($Resource in @($Application.requiredResourceAccess)) {

            $ResourceSP = Get-GraphObject -Uri "$GraphV1/servicePrincipals?`$filter=appId eq '$($Resource.resourceAppId)'&`$select=id,appId,displayName,appRoles,oauth2PermissionScopes"

            $ResourceServicePrincipal = @($ResourceSP.value) | Select-Object -First 1

            foreach ($Permission in @($Resource.resourceAccess)) {

                $PermissionName = $Permission.id
                $PermissionType = $Permission.type

                if ($ResourceServicePrincipal) {

                    if ($PermissionType -eq "Role") {

                        $MatchedPermission = @($ResourceServicePrincipal.appRoles) |
                            Where-Object { $_.id -eq $Permission.id }

                        if ($MatchedPermission) {
                            $PermissionName = $MatchedPermission[0].value
                        }
                    }
                    elseif ($PermissionType -eq "Scope") {

                        $MatchedPermission = @($ResourceServicePrincipal.oauth2PermissionScopes) |
                            Where-Object { $_.id -eq $Permission.id }

                        if ($MatchedPermission) {
                            $PermissionName = $MatchedPermission[0].value
                        }
                    }
                }

                $RequiredPermissions += [PSCustomObject]@{
                    ResourceAppId = $Resource.resourceAppId
                    ResourceName  = $ResourceServicePrincipal.displayName
                    PermissionId  = $Permission.id
                    Permission    = $PermissionName
                    Type          = $PermissionType
                }
            }
        }
    }

    # -----------------------------------------------------------------------
    # FEDERATED IDENTITY CREDENTIALS
    # -----------------------------------------------------------------------

    $FederatedCredentials = @()

    if ($Application) {
        $FederatedCredentials = @(
            Get-GraphCollection -Uri "$GraphV1/applications/$($Application.id)/federatedIdentityCredentials"
        )
    }

    # -----------------------------------------------------------------------
    # SAVE INVESTIGATION
    # -----------------------------------------------------------------------

    $SPNFolderName = ($SPN.displayName -replace '[^a-zA-Z0-9_-]', '_')

    $SPNFolder = Join-Path $ReportPath "$SPNFolderName`_$SPNId"

    New-Item -Path $SPNFolder -ItemType Directory -Force | Out-Null

    $MatchingEvents = @(
        $MatchedSignIns |
            Where-Object { $_.servicePrincipalId -eq $SPNId }
    )

    $Investigation = [PSCustomObject]@{
        InvestigationStatus = "POTENTIALLY COMPROMISED"
        InvestigationDate   = $StartTime
        ServicePrincipal    = $SPN
        Application         = $Application
        MatchingSignIns     = $MatchingEvents
        Owners              = $Owners
        RequiredPermissions = $RequiredPermissions
        AppRoleAssignments  = $AppRoleAssignments
        OAuth2PermissionGrants = $OAuthGrants
        Credentials         = $Credentials
        FederatedIdentityCredentials = $FederatedCredentials
    }

    $Investigation |
        ConvertTo-Json -Depth 30 |
        Set-Content -Path (Join-Path $SPNFolder "SPN_Investigation.json") -Encoding UTF8

    $MatchingEvents |
        Export-Csv (Join-Path $SPNFolder "Matching_SignIns.csv") -NoTypeInformation

    $RequiredPermissions |
        Export-Csv (Join-Path $SPNFolder "Required_API_Permissions.csv") -NoTypeInformation

    $ResolvedAppRoleAssignments |
    Export-Csv (Join-Path $SPNFolder "Granted_Application_Permissions.csv") -NoTypeInformation

    $OAuthGrants |
        Export-Csv (Join-Path $SPNFolder "Delegated_Permissions.csv") -NoTypeInformation

    $Credentials |
        Export-Csv (Join-Path $SPNFolder "Credentials.csv") -NoTypeInformation

    $FederatedCredentials |
        ConvertTo-Json -Depth 15 |
        Set-Content -Path (Join-Path $SPNFolder "Federated_Identity_Credentials.json") -Encoding UTF8

    $Owners |
        ConvertTo-Json -Depth 10 |
        Set-Content -Path (Join-Path $SPNFolder "Owners.json") -Encoding UTF8

    # -----------------------------------------------------------------------
    # CONSOLE REPORT
    # -----------------------------------------------------------------------

    Write-Host ""
    Write-Host "SERVICE PRINCIPAL INFORMATION" -ForegroundColor Cyan

    Write-Host "Display Name: $($SPN.displayName)"
    Write-Host "Application ID: $AppId"
    Write-Host "Service Principal ID: $SPNId"
    Write-Host "Account Enabled: $($SPN.accountEnabled)"
    Write-Host "Created: $($SPN.createdDateTime)"
    Write-Host "Publisher: $($SPN.publisherName)"

    Write-Host ""
    Write-Host "MATCHING SIGN-INS" -ForegroundColor Cyan

    $MatchingEvents |
        Format-Table createdDateTime, ipAddress, resourceDisplayName, correlationId -AutoSize

    Write-Host ""
    Write-Host "API PERMISSIONS" -ForegroundColor Cyan

    $RequiredPermissions |
        Format-Table ResourceName, Permission, Type -AutoSize

    Write-Host ""
    Write-Host "GRANTED APPLICATION PERMISSIONS" -ForegroundColor Cyan

    $ResolvedAppRoleAssignments |
    Format-Table `
        ResourceDisplayName,
        PermissionName,
        PermissionDisplayName,
        PrincipalDisplayName `
        -AutoSize -Wrap

    Write-Host ""
    Write-Host "DELEGATED PERMISSIONS" -ForegroundColor Cyan

    $OAuthGrants |
        Format-Table resourceId, consentType, scope, principalId -AutoSize

    Write-Host ""
    Write-Host "CLIENT SECRETS AND CERTIFICATES" -ForegroundColor Cyan

    if ($Credentials.Count -eq 0) {
        Write-Host "No credentials found." -ForegroundColor Yellow
    }
    else {
        foreach ($Credential in $Credentials) {

            if ($Credential.RecentlyCreated) {

                Write-Host ""
                Write-Host "!!! RECENT CREDENTIAL DETECTED !!!" -ForegroundColor Red -BackgroundColor Black

                Write-Host "Type: $($Credential.CredentialType)" -ForegroundColor Red
                Write-Host "Name: $($Credential.DisplayName)" -ForegroundColor Red
                Write-Host "Key ID: $($Credential.KeyId)" -ForegroundColor Red
                Write-Host "Created: $($Credential.CreatedDateTime)" -ForegroundColor Red
                Write-Host "Expires: $($Credential.EndDateTime)" -ForegroundColor Red

                Write-Log "RECENT CREDENTIAL: $($Credential.CredentialType) / $($Credential.DisplayName) / $($Credential.KeyId)" "ALERT"
            }
            else {

                Write-Host "$($Credential.CredentialType) | $($Credential.DisplayName) | Created: $($Credential.CreatedDateTime)" -ForegroundColor Green
            }
        }
    }

    $InvestigationResults.Add(
        [PSCustomObject]@{
            ServicePrincipalName = $SPN.displayName
            ServicePrincipalId   = $SPNId
            ApplicationId        = $AppId
            MatchingEvents       = $MatchingEvents.Count
            UniqueSourceIPs      = (@($MatchingEvents.ipAddress | Sort-Object -Unique) -join "; ")
            RecentCredentials    = @($Credentials | Where-Object RecentlyCreated).Count
            Status               = "POTENTIALLY COMPROMISED"
        }
    )

    Write-Log "Investigation completed for $($SPN.displayName)." "SUCCESS"
}

# ---------------------------------------------------------------------------
# FINAL INCIDENT RESPONSE REPORT
# ---------------------------------------------------------------------------

Write-Host ""
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "SERVICE PRINCIPAL INCIDENT RESPONSE SUMMARY" -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan

Write-Host "Total sign-in events: $($AllSignIns.Count)"
Write-Host "IOC matches: $($MatchedSignIns.Count)"
Write-Host "Affected Service Principals: $($AffectedSPNs.Count)"

if ($InvestigationResults.Count -gt 0) {

    Write-Host ""
    Write-Host "POTENTIALLY COMPROMISED SERVICE PRINCIPALS:" -ForegroundColor Red

    $InvestigationResults | Format-Table -AutoSize

    $InvestigationResults |
        Export-Csv (Join-Path $ReportPath "Incident_Summary.csv") -NoTypeInformation

    $InvestigationResults |
        ConvertTo-Json -Depth 10 |
        Set-Content -Path (Join-Path $ReportPath "Incident_Summary.json") -Encoding UTF8
}
else {

    Write-Host "No potentially compromised Service Principals identified." -ForegroundColor Green
}

# ---------------------------------------------------------------------------
# IOC REFERENCE
# ---------------------------------------------------------------------------

$IOCIPs |
    ForEach-Object {
        [PSCustomObject]@{
            IOC = $_
            MatchCount = @($MatchedSignIns | Where-Object ipAddress -eq $_).Count
        }
    } |
    Export-Csv (Join-Path $ReportPath "IOC_Reference.csv") -NoTypeInformation

# ---------------------------------------------------------------------------
# COMPLETION
# ---------------------------------------------------------------------------

Write-Log "Incident response completed." "SUCCESS"
Write-Log "Results saved to: $ReportPath" "SUCCESS"

Write-Host ""
Write-Host "REPORT LOCATION: $ReportPath" -ForegroundColor Green
Write-Host ""

Disconnect-MgGraph
