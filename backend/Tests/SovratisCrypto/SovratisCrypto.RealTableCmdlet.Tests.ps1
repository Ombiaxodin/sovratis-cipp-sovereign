# Regression: the REAL AzBobbyTables parameter validation must accept what the hooks hand on.
# Earlier tests faked Add-AzDataTableLargeEntity, which validates nothing, and so missed that a hashtable piped
# through Protect-SovratisEntity arrives wrapped in a PSObject and is rejected with
# "PartitionKey and RowKey must be provided in the input PSObject entity with correct casing!".
# The connection string points at a closed port, so a call that passes validation fails later with a connection error.

BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $env:CIPPRootPath = $RepoRoot
    foreach ($File in Get-ChildItem -Path (Join-Path $RepoRoot 'Modules/SovratisCrypto') -Include *.ps1 -Recurse) { . $File.FullName }
    $Manifest = Get-ChildItem -Path (Join-Path $RepoRoot 'Modules/AzBobbyTables') -Filter AzBobbyTables.psd1 -Recurse | Select-Object -First 1
    Import-Module $Manifest.FullName -Force
    $Key = 'Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=='
    $script:Ctx = New-AzDataTableContext -TableName 'FeatureFlags' -ConnectionString "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=$Key;TableEndpoint=http://127.0.0.1:1/devstoreaccount1;"

    function Get-ValidationError {
        param($Entity)
        try { Add-AzDataTableLargeEntity -Context $script:Ctx -Entity $Entity -Force -ErrorAction Stop; return $null }
        catch { if ($_.Exception.Message -match 'Cannot validate argument|PartitionKey and RowKey') { return $_.Exception.Message } else { return $null } }
    }
}

Describe 'Hook output vs real AzBobbyTables validation' {
    BeforeEach {
        $script:SovratisKeyCache = $null; $script:SovratisEncryptionPolicy = $null
        $env:AzureWebJobsStorage = 'UseDevelopmentStorage=true'; $env:SOVRATIS_ENC_MODE = $null
        $env:SOVRATIS_ENC_PROVIDER = 'LocalDevelopment'; $env:SOVRATIS_KEK_REF = 'dev-kek-1'
        $K = [byte[]]::new(32); [System.Security.Cryptography.RandomNumberGenerator]::Fill($K); $env:SOVRATIS_DEV_KEK = ConvertTo-SovratisB64Url $K
        function Get-CippTable { param($tablename) @{ Context = [pscustomobject]@{ TableName = $tablename } } }
        function ConvertTo-CIPPODataFilterValue { param($Value, $Type) $Value }
        # In-memory table for the dev root-key store and the tenant salt (not the cmdlet under test)
        $script:Store = @{}
        function Get-CIPPAzDataTableEntity { param($Context, $Filter)
            $pk = if ($Filter -match "PartitionKey eq '([^']+)'") { $Matches[1] }; $rk = if ($Filter -match "RowKey eq '([^']+)'") { $Matches[1] }
            $script:Store.Values | Where-Object { $_.T -eq $Context.TableName -and $_.PartitionKey -eq $pk -and (-not $rk -or $_.RowKey -eq $rk) } | ForEach-Object { [pscustomobject]$_ } }
        function Add-AzDataTableEntity { param($Context, $Entity)
            $k = "$($Context.TableName)|$($Entity.PartitionKey)|$($Entity.RowKey)"
            if ($script:Store.ContainsKey($k)) { throw 'Conflict' }; $script:Store[$k] = $Entity + @{ T = $Context.TableName } }
    }

    It 'the real cmdlet rejects an entity without keys (the check is live)' {
        Get-ValidationError -Entity @{ Enabled = $true } | Should -Not -BeNullOrEmpty
    }
    It 'accepts a plain hashtable' {
        Get-ValidationError -Entity @(@{ PartitionKey = 'FeatureFlag'; RowKey = 'X'; Enabled = $true }) | Should -BeNullOrEmpty
    }
    It 'accepts a hashtable after an unprotected table passes through the hook (what Get-CIPPFeatureFlag writes)' {
        $List = [System.Collections.Generic.List[object]]::new(); $List.Add(@{ PartitionKey = 'FeatureFlag'; RowKey = 'X'; Enabled = $true })
        $Out = @($List.ToArray() | Protect-SovratisEntity -Table 'FeatureFlags')
        Get-ValidationError -Entity $Out | Should -BeNullOrEmpty
    }
    It 'accepts the hashtable the hook returns for a protected table' {
        $Out = @(@(@{ PartitionKey = 'tenant.onmicrosoft.com'; RowKey = 'Users-1'; Data = '{"a":1}'; Type = 'Users' }) | Protect-SovratisEntity -Table 'CippReportingDB')
        $Out[0].Data | Should -BeLike 'sov1.*'
        Get-ValidationError -Entity $Out | Should -BeNullOrEmpty
    }
    It 'accepts an object entity for protected and unprotected tables' {
        $Obj = [pscustomobject]@{ PartitionKey = 'p'; RowKey = 'r'; Data = 'x' }
        Get-ValidationError -Entity @($Obj | Protect-SovratisEntity -Table 'Tenants') | Should -BeNullOrEmpty
        Get-ValidationError -Entity @($Obj | Protect-SovratisEntity -Table 'CippReportingDB') | Should -BeNullOrEmpty
    }
    It 'accepts the exact call Invoke-ExecRefreshMyAccess and Get-CIPPFeatureFlag make, through the real wrapper' {
        . (Join-Path $RepoRoot 'Modules/CIPPCore/Public/Add-CIPPAzDataTableEntity.ps1')
        function Test-CIPPTableNotFound { param($e) $false }; function Repair-CIPPTable { param($Context) }
        $Err = $null
        try { Add-CIPPAzDataTableEntity -Context $script:Ctx -Entity @{ PartitionKey = 'FeatureFlag'; RowKey = 'X'; Enabled = $true } -Force }
        catch { $Err = $_.Exception.Message }
        $Err | Should -Not -BeLike '*PartitionKey and RowKey*'
    }
}
