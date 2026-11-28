// Sovratis Sovereign Cloud Manager: full deployment template.
//
// Superset of cipp-deploy.bicep (kept untouched so upstream merges stay conflict-free). On top of the CIPP-NG
// web app, plan and CIPP key vault it creates the Phase 1 key plane and data plane:
//   - Managed HSM (purge protection on)                      -> holds the KEK and the storage CMK
//   - dedicated key-plane Key Vault (SOVRATIS_RDK_VAULT)     -> holds the HSM-wrapped Root Data Key
//   - storage account with an ACCOUNT-SCOPED table/queue key (+ infrastructure encryption), optionally CMK
//   - identity the storage account uses to reach its CMK
//   - Azure RBAC: web app -> 'Key Vault Secrets User' (READ ONLY) on the key-plane vault
//   - the SOVRATIS_* app settings and AzureWebJobsStorage pointing at the new storage account
//
// WHAT A TEMPLATE CANNOT DO (run infra-sovratis/Deploy-SovratisInfrastructure.ps1 ONCE after this deployment):
//   1. Activate the Managed HSM (Security Domain download = a quorum ceremony with human custodians).
//   2. Create the HSM keys and the Managed HSM LOCAL RBAC assignments (data plane; ARM has no resource for local
//      role assignments, and keys need an activated HSM).
//   3. Provision the first Root Data Key (the HSM wraps it for an operator; the app identity may not write the vault).
// The script is idempotent and skips everything this template already created.
//
// Until steps 1-3 are done the app starts but cannot write encrypted tables (fail closed, by design).
//
// STATUS: not compiled or deployed (no Bicep CLI in the authoring environment). Build and what-if first:
//   az bicep build --file deployment/sovratis-deploy.bicep
//   az deployment group what-if -g <rg> --template-file deployment/sovratis-deploy.bicep --parameters ...
// Items marked [?] are unverified against a live subscription.
//
// RE-DEPLOYING over a running instance: keep the same parameters. In particular keep enableStorageCmk=true once
// the CMK is on, otherwise the storage encryption block is reset to Microsoft-managed keys.

@description('Name used as base for the web app, the CIPP key vault and plan. The web app and the CIPP key vault MUST share a name (the backend resolves its vault as WEBSITE_SITE_NAME).')
param baseName string = 'sovcipp'

@description('Container image for the web app, as DOCKER|<image>. Must be anonymously pullable (public GHCR package) with this template.')
param containerImage string = 'DOCKER|ghcr.io/ombiaxodin/sovratis-cipp-sovereign:latest'

@description('Location for all resources.')
param location string = resourceGroup().location

@description('AAD tenant allow-list for CIPP auth app setting. Defaults to * (all tenants).')
param aadTenantId string = '*'

@description('When true (default), placeholder CIPP Key Vault secrets are created for a fresh deployment. Set false when redeploying over an existing instance.')
param updateKeyVaultSecrets bool = true

@description('Prefix for the key-plane resources: <prefix>-hsm, <prefix>-rdk, <prefix>st, <prefix>-stid. Must match -NamePrefix of Deploy-SovratisInfrastructure.ps1.')
@minLength(3)
@maxLength(11)
param namePrefix string

@description('Entra object ID(s) that become Managed HSM administrators at creation. One GUID, or several separated by commas. (Text, not an array: the portal form passes array parameters as strings.) Cannot be changed through ARM later.')
@minLength(36)
param hsmAdministratorObjectIds string

@description('Public network access for the Managed HSM and the key-plane vault. Move to Disabled once private endpoints exist.')
@allowed([
  'Enabled'
  'Disabled'
])
param keyPlanePublicNetworkAccess string = 'Enabled'

@description('Soft-delete retention (days) for the Managed HSM and the key-plane vault.')
@minValue(7)
@maxValue(90)
param softDeleteRetentionDays int = 90

@description('Name of the HSM key that wraps the Root Data Key.')
param kekName string = 'sov-kek'

@description('Name of the HSM key used as the storage account CMK.')
param storageCmkName string = 'sov-storage-cmk'

@description('Enable customer-managed-key encryption on the storage account. Leave false on the FIRST deployment (the HSM is not activated and the key does not exist yet), then redeploy with true after Deploy-SovratisInfrastructure.ps1 has created the key and the storage identity role.')
param enableStorageCmk bool = false

@description('Pin a specific CMK version. Empty = follow the latest version. [?] confirm for Managed HSM keys.')
param storageCmkKeyVersion string = ''

// ---------------------------------------------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------------------------------------------
var suffix = substring(toLower(uniqueString(resourceGroup().id, resourceGroup().location)), 0, 5)
var webAppName = toLower('${baseName}${suffix}')
var serverFarmName = '${webAppName}-plan'
var uniqueResourceNameBase = toLower('${baseName}${suffix}')

var hsmName = '${namePrefix}-hsm'
var rdkVaultName = '${namePrefix}-rdk'
var storageName = '${namePrefix}st'
var storageIdentityName = '${namePrefix}-stid'
// The code pins *.managedhsm.azure.net and *.vault.azure.net (management tenant stays in global Azure).
var hsmUri = 'https://${hsmName}.managedhsm.azure.net'
var kekRef = '${hsmUri}/keys/${kekName}'
var keyVaultSecretsUserRole = '4633458b-17de-408a-b874-0445c86b69e6'

// ---------------------------------------------------------------------------------------------------------------
// Key plane
// ---------------------------------------------------------------------------------------------------------------
resource storageIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: storageIdentityName
  location: location
}

// Created UNACTIVATED. Activation (Security Domain download) is a manual quorum ceremony; see the header.
resource hsm 'Microsoft.KeyVault/managedHSMs@2023-07-01' = {
  name: hsmName
  location: location
  sku: {
    family: 'B'
    name: 'Standard_B1'
  }
  properties: {
    tenantId: subscription().tenantId
    initialAdminObjectIds: split(replace(hsmAdministratorObjectIds, ' ', ''), ',')
    enableSoftDelete: true
    softDeleteRetentionInDays: softDeleteRetentionDays
    enablePurgeProtection: true
    publicNetworkAccess: keyPlanePublicNetworkAccess
    networkAcls: {
      bypass: 'AzureServices'
      defaultAction: 'Allow'
    }
  }
}

// Standard vault (Managed HSM has no secrets API). RBAC mode: no access policies.
resource rdkVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: rdkVaultName
  location: location
  properties: {
    sku: {
      family: 'A'
      name: 'standard'
    }
    tenantId: subscription().tenantId
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: softDeleteRetentionDays
    enablePurgeProtection: true
    publicNetworkAccess: keyPlanePublicNetworkAccess
    networkAcls: {
      bypass: 'AzureServices'
      defaultAction: 'Allow'
    }
  }
}

// The web app can READ the wrapped root key and nothing else on this vault. Writing it stays with operators.
resource rdkVaultReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(rdkVault.id, webApp.id, keyVaultSecretsUserRole)
  scope: rdkVault
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', keyVaultSecretsUserRole)
    principalId: webApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Data plane: storage with an account-scoped table/queue key.
// The key type is chosen at creation and cannot be changed; infrastructure encryption likewise. [?] confirm both
// property names/combination with CMK on the first what-if.
// ---------------------------------------------------------------------------------------------------------------
resource storageAccount 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: storageName
  location: location
  sku: {
    name: 'Standard_ZRS'
  }
  kind: 'StorageV2'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${storageIdentity.id}': {}
    }
  }
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    // The backend consumes AzureWebJobsStorage as a shared-key connection string; this must stay enabled.
    allowSharedKeyAccess: true
    allowCrossTenantReplication: false
    defaultToOAuthAuthentication: true
    publicNetworkAccess: 'Enabled'
    networkAcls: {
      bypass: 'AzureServices'
      defaultAction: 'Allow'
    }
    encryption: {
      keySource: enableStorageCmk ? 'Microsoft.Keyvault' : 'Microsoft.Storage'
      requireInfrastructureEncryption: true
      identity: enableStorageCmk ? {
        userAssignedIdentity: storageIdentity.id
      } : null
      keyvaultproperties: enableStorageCmk ? {
        keyvaulturi: hsmUri
        keyname: storageCmkName
        keyversion: empty(storageCmkKeyVersion) ? null : storageCmkKeyVersion
      } : null
      services: {
        table: {
          enabled: true
          keyType: 'Account'
        }
        queue: {
          enabled: true
          keyType: 'Account'
        }
        blob: {
          enabled: true
        }
        file: {
          enabled: true
        }
      }
    }
  }
}

resource fileServices 'Microsoft.Storage/storageAccounts/fileServices@2024-01-01' = {
  parent: storageAccount
  name: 'default'
  properties: {
    protocolSettings: {
      smb: {
        versions: 'SMB3.1.1'
        authenticationMethods: 'Kerberos'
        kerberosTicketEncryption: 'AES-256'
        channelEncryption: 'AES-256-GCM'
      }
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// App (unchanged from cipp-deploy.bicep except for the storage connection and the SOVRATIS_* settings)
// ---------------------------------------------------------------------------------------------------------------
resource appServicePlan 'Microsoft.Web/serverfarms@2022-09-01' = {
  name: serverFarmName
  location: location
  sku: {
    name: 'B2'
    tier: 'Basic'
    size: 'B2'
    family: 'B'
    capacity: 1
  }
  kind: 'linux'
  properties: {
    perSiteScaling: false
    maximumElasticWorkerCount: 1
    isSpot: false
    reserved: true
    isXenon: false
    hyperV: false
    targetWorkerCount: 1
    targetWorkerSizeId: 0
  }
}

resource webApp 'Microsoft.Web/sites@2024-11-01' = {
  name: webAppName
  location: location
  kind: 'app,linux,container'
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    serverFarmId: appServicePlan.id
    httpsOnly: true
    reserved: true
    siteConfig: {
      linuxFxVersion: containerImage
      acrUseManagedIdentityCreds: false
      alwaysOn: true
      http20Enabled: true
      use32BitWorkerProcess: false
      healthCheckPath: '/api/setup/health'
      autoHealEnabled: true
      autoHealRules: {
        triggers: {
          statusCodes: [
            {
              status: 500
              subStatus: 0
              win32Status: 0
              count: 5
              timeInterval: '00:10:00'
              path: '/api/setup/health'
            }
          ]
        }
        actions: {
          actionType: 'Recycle'
          minProcessExecutionTime: '00:10:00'
        }
      }
      appSettings: [
        {
          name: 'AzureWebJobsStorage'
          value: 'DefaultEndpointsProtocol=https;AccountName=${storageAccount.name};AccountKey=${storageAccount.listKeys().keys[0].value};EndpointSuffix=${environment().suffixes.storage}'
        }
        {
          name: 'WEBSITE_AUTH_AAD_ALLOWED_TENANTS'
          value: aadTenantId
        }
        {
          name: 'WEBSITE_RESOURCE_GROUP'
          value: resourceGroup().name
        }
        {
          name: 'SOVRATIS_ENC_PROVIDER'
          value: 'AzureManagedHsm'
        }
        {
          name: 'SOVRATIS_KEK_REF'
          value: kekRef
        }
        {
          name: 'SOVRATIS_RDK_VAULT'
          value: rdkVaultName
        }
        {
          name: 'SOVRATIS_ENC_MODE'
          value: 'Enforce'
        }
      ]
    }
  }
}

// CIPP's own key vault (SAM credentials written by the setup UI). Unchanged from upstream.
resource keyVault 'Microsoft.KeyVault/vaults@2022-07-01' = {
  name: uniqueResourceNameBase
  location: location
  properties: {
    sku: {
      family: 'A'
      name: 'standard'
    }
    tenantId: subscription().tenantId
    accessPolicies: [
      {
        tenantId: subscription().tenantId
        objectId: webApp.identity.principalId
        permissions: {
          keys: []
          secrets: [
            'all'
          ]
          certificates: []
        }
      }
    ]
    enabledForDeployment: true
    enabledForDiskEncryption: false
    enabledForTemplateDeployment: true
  }
}

resource applicationIdSecret 'Microsoft.KeyVault/vaults/secrets@2022-07-01' = if (updateKeyVaultSecrets) {
  parent: keyVault
  name: 'applicationid'
  properties: {
    contentType: 'text/plain'
    value: 'LongApplicationId'
  }
}

resource applicationSecretSecret 'Microsoft.KeyVault/vaults/secrets@2022-07-01' = if (updateKeyVaultSecrets) {
  parent: keyVault
  name: 'applicationsecret'
  properties: {
    contentType: 'text/plain'
    value: 'AppSecret'
  }
}

resource refreshTokenSecret 'Microsoft.KeyVault/vaults/secrets@2022-07-01' = if (updateKeyVaultSecrets) {
  parent: keyVault
  name: 'refreshtoken'
  properties: {
    contentType: 'text/plain'
    value: 'RefreshToken'
  }
}

resource tenantIdSecret 'Microsoft.KeyVault/vaults/secrets@2022-07-01' = if (updateKeyVaultSecrets) {
  parent: keyVault
  name: 'tenantid'
  properties: {
    contentType: 'text/plain'
    value: 'tenantId'
  }
}

// Upstream grants the web app Contributor on ITSELF (self-management). Scope is the web app only.
resource roleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(webApp.id, 'Contributor', 'cipp')
  scope: webApp
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b24988ac-6180-42a0-ab88-20f7382dd24c')
    principalId: webApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource tag 'Microsoft.Resources/tags@2022-09-01' = {
  name: 'default'
  properties: {
    tags: {
      Linux: 'true'
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Outputs: feed these into Deploy-SovratisInfrastructure.ps1
// ---------------------------------------------------------------------------------------------------------------
output hostname string = webApp.properties.defaultHostName
output webAppName string = webApp.name
output keyVaultName string = keyVault.name
output hsmName string = hsm.name
output hsmUri string = hsmUri
output rdkVaultName string = rdkVault.name
output storageAccountName string = storageAccount.name
output storageIdentityPrincipalId string = storageIdentity.properties.principalId
output kekRef string = kekRef
