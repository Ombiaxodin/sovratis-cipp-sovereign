# Sovratis Sovereign Cloud Manager: deployment guide

This is the single entry point for putting the platform into an Azure tenant. It says **which file is used for what, where it is entered, and in which order**. Details live in the runbooks it links to.

> Status (live run 2026-11-29): image, template, key-plane script and root key have run end to end; the app writes encrypted rows and reads them back. **Not yet done:** live checks 4 to 7 (runbook section 4), key rotation, a Security Domain restore drill, DELOS. Items marked **[?]** are still unverified assumptions.

## 1. Which file does what

| File | What it is | Where you use it |
|---|---|---|
| `ghcr.io/ombiaxodin/sovratis-cipp-sovereign:<version>` | The application image, built by GitHub from a published Release (`release-container.yml`). Package must stay **public**, or the web app needs registry credentials. | Template parameter `containerImage` (as `DOCKER\|ghcr.io/ombiaxodin/sovratis-cipp-sovereign:<version>`), later: web app > Deployment Center |
| [sovratis-deploy.json](sovratis-deploy.json) | ARM template for the Azure portal. Hand-translated from the Bicep, not compiled. | Portal > *Deploy a custom template* > *Build your own template* > *Load file* |
| [sovratis-deploy.bicep](sovratis-deploy.bicep) | Source of the template. The portal editor rejects `.bicep`. | `az deployment group create` / `what-if`, or `az bicep build` to regenerate the JSON |
| [../infra-sovratis/Deploy-SovratisInfrastructure.ps1](../infra-sovratis/Deploy-SovratisInfrastructure.ps1) | Everything a template cannot do: HSM activation, HSM keys, Managed HSM local roles, first root key. Run **once**, idempotent. | Operator workstation with Azure CLI |
| `cipp-deploy*.json/bicep`, `cipp-migration.*`, `Invoke-CippMigration.ps1` | Upstream CIPP files. **Not used** for this product. Kept unchanged to keep merges small. | Do not deploy |
| [../.github/workflows/sovratis-release.yml](../.github/workflows/sovratis-release.yml) | Optional pipeline: tests, build in your own ACR, approval, deploy, rollback. | GitHub Actions. **Keep disabled** until Azure/OIDC is configured |
| [../backend/Config/EncryptionPolicy.json](../backend/Config/EncryptionPolicy.json) | Which tables/properties are encrypted. Baked into the image. | Not deployed separately; change = new release |
| [../backend/Config/CloudEnvironments.json](../backend/Config/CloudEnvironments.json) | Catalog of cloud environments (`Global`, `DELOS`). Baked into the image. | Not deployed separately |

## 2. What the template creates

Prefix `P` = parameter `namePrefix`, `S` = a 5-character suffix derived from the resource group.

| Resource | Name | Purpose |
|---|---|---|
| Web App (Linux container) + plan B2 | `<baseName><S>` | The application. System-assigned identity. Health check `/api/setup/health` |
| Key Vault (CIPP) | `<baseName><S>` | SAM credentials written by the setup wizard. Placeholder secrets `applicationid`, `applicationsecret`, `refreshtoken`, `tenantid` |
| Managed HSM (**not activated**) | `P-hsm` | Holds the key-encryption key `sov-kek` and the storage key `sov-storage-cmk` (created later by the script). Purge protection on |
| Key Vault (key plane) | `P-rdk` | Holds the HSM-wrapped Root Data Key. Web app: **read-only** (Key Vault Secrets User). Managed HSM has no secrets API, hence a second vault |
| Storage account | `Pst` | Application tables. ZRS, TLS 1.2, account-scoped table/queue key, infrastructure encryption. Shared-key access stays on (the backend needs it) |
| User-assigned identity | `P-stid` | Lets the storage account use the HSM key for CMK |
| Role assignments | n/a | Web app: Secrets User on `P-rdk`; Contributor on itself (upstream self-management) |
| App settings on the web app | n/a | `AzureWebJobsStorage` (new storage), `SOVRATIS_ENC_PROVIDER=AzureManagedHsm`, `SOVRATIS_KEK_REF`, `SOVRATIS_RDK_VAULT`, `SOVRATIS_ENC_MODE=Enforce`, `WEBSITE_AUTH_AAD_ALLOWED_TENANTS`, `WEBSITE_RESOURCE_GROUP` |

**Not created by the template:** Easy Auth / the Entra app registration for sign-in **[?]**, the SAM app registration, the DELOS app registration, HSM activation, HSM keys, HSM local roles, the root key, private endpoints.

## 3. Before you start

- Azure rights: **Owner**, or Contributor plus *Role Based Access Control Administrator* (or User Access Administrator), on the resource group. PIM is not required.
- A **resource group** in a region that offers Managed HSM.
- **HSM administrator object ID(s):** Entra ID > Users (or Groups) > the account > *Object ID*. Several: comma-separated in one text field. Prefer a group so access survives personnel changes.
- At least **three custodians** for the Security Domain, each with an RSA key pair and a certificate (`.cer`) generated on their own machine. Private keys never leave them.
- Cost: a Managed HSM bills hourly from creation. Do not create it to "try it".
- Tools for step 5: Azure CLI 2.60+ and PowerShell 7.

## 4. Order of work

### Step 1: publish the image

1. Merge to `main`. On GitHub: *Releases > Draft a new release*, tag `v<x.y.z>`, **not** a pre-release, publish.
2. Wait for the workflow *release-container* (about 12 minutes). Result: `ghcr.io/ombiaxodin/sovratis-cipp-sovereign:<x.y.z>` and `:latest`.
3. Check the package is **public** (Package settings).

Always deploy a **version tag** instead of `latest`, so a restart never changes the running version.

### Step 2: deploy the template (portal)

1. Portal > *Deploy a custom template* > *Build your own template* > *Load file* > `sovratis-deploy.json` > *Save*.
2. Fill in:

| Parameter | Value |
|---|---|
| Resource group | your group |
| `baseName` | for example `sovcipp` |
| `containerImage` | `DOCKER\|ghcr.io/ombiaxodin/sovratis-cipp-sovereign:<x.y.z>` |
| `aadTenantId` | your Entra tenant ID (restricts who may sign in); `*` = any |
| `namePrefix` | 3 to 11 lowercase letters/digits, for example `sovprod`. Becomes `sovprod-hsm`, `sovprod-rdk`, `sovprodst` |
| `hsmAdministratorObjectIds` | object ID(s), comma-separated, **one text field** (not a JSON array) |
| `updateKeyVaultSecrets` | `true` on the first run, **`false` on every later run**, or the SAM secrets are reset to placeholders |
| `enableStorageCmk` | `false` now. Set to `true` only after step 5, and **keep it true** on every later deployment |
| others | defaults |

3. Create. Open the deployment *Outputs* and note `webAppName`, `hsmName`, `rdkVaultName`, `storageAccountName`.

Redeploys: the same template can be run again with a new `containerImage` to update the version. **Caution [?]:** the template defines the web app's app settings, and a deployment can replace the whole list. Settings you added by hand (for example the three DELOS variables) may be removed: note them and re-check after every redeploy, or update only the image via Deployment Center instead.

### Step 3: sign-in and first access

The web app uses Entra sign-in in front of the app (Easy Auth). The template does **not** configure it **[?]**: set it up under web app > *Authentication* (Microsoft provider, single tenant, require authentication) if it is not already active.

Who may use the app is decided by the table `allowedUsers` in the storage account `Pst`:

| Field | Value |
|---|---|
| PartitionKey | `User` |
| RowKey | the sign-in name in lower case, for example `name@company.com` |
| Roles / ManualRoles | `["superadmin"]` |
| AutoRoles | `[]` |
| Source | `Manual` |

Add it in the portal: storage account > *Storage browser* > Tables > `allowedUsers` > *Add entity*. The browser uses Entra by default (`defaultToOAuthAuthentication`): either grant yourself **Storage Table Data Contributor** on the account, or switch to *Access key* in the browser. If sign-in works but the app says "Access Denied", read section 7.

### Step 4: setup wizard (SAM app)

Open `https://<webAppName>.azurewebsites.net`, the setup wizard creates the CIPP SAM application for the **Global** cloud and writes its credentials into the CIPP Key Vault (`applicationid`, `applicationsecret`, `refreshtoken`, `tenantid`). Follow the wizard. Afterwards the app can connect Global tenants.

### Step 5: key plane (script, once)

Run from a **local terminal** (not Cloud Shell: a session that ends after activation loses the Security Domain), with `az login` done and the Azure CLI installed (`brew install azure-cli`). Use the **same** prefix and resource group as the template; `-FunctionAppName` is the template output `webAppName` (the name is historical, it is the web app).

```powershell
cd infra-sovratis
# 1. dry run
./Deploy-SovratisInfrastructure.ps1 -SubscriptionId <sub> -ResourceGroup <rg> -Location <region> `
    -NamePrefix sovprod -FunctionAppName <webAppName> -HsmAdministratorObjectIds <oid> -WhatIf
# 2. run: it stops with exit code 2 while the HSM is not activated
./Deploy-SovratisInfrastructure.ps1 <same parameters>
# 3. activation ceremony with all custodians present
./Deploy-SovratisInfrastructure.ps1 <same parameters> -ActivateHsm `
    -SecurityDomainCertificates c1.cer,c2.cer,c3.cer -SecurityDomainQuorum 2
# 4. finish: keys, HSM roles, verification
./Deploy-SovratisInfrastructure.ps1 <same parameters>
# 5. first Root Data Key, then revoke the operator's temporary rights
./Deploy-SovratisInfrastructure.ps1 <same parameters> -ProvisionRootKey
./Deploy-SovratisInfrastructure.ps1 <same parameters> -RevokeOperatorGrants
```

**Security Domain file** `sovratis-hsm-security-domain.json`: move it off the machine immediately and store it separately from the custodians' private keys. Without the file plus a quorum of private keys, a lost HSM means all keys, and so all encrypted data, are gone.

The script already enabled the storage CMK. Bring the template in line: redeploy once with `enableStorageCmk = true` and `updateKeyVaultSecrets = false`. The script prints a PASS/FAIL list at the end of each run; resolve every FAIL before real data goes in.

### Step 6: verify

Run the seven live checks in [../docs-sovratis/Runbook-Phase1-Infrastructure.md](../docs-sovratis/Runbook-Phase1-Infrastructure.md), section 4. They confirm the items marked **[?]** (HSM token audience, API version, CMK on Tables).

### Step 7: DELOS (only if you manage DELOS tenants)

Needs its own app registration inside DELOS and three app settings. Full procedure: [../docs-sovratis/Runbook-DELOS-Onboarding.md](../docs-sovratis/Runbook-DELOS-Onboarding.md). Until done, DELOS shows "(not configured)" in the tenant connect dialog; that is intended.

## 5. Where each value is entered

| Value | Entered where | Notes |
|---|---|---|
| Image version | Template `containerImage`, or web app > Deployment Center | Use version tags |
| Template parameters | Portal deployment form | Table in step 2 |
| First superadmin | Storage account `Pst` > table `allowedUsers` | Step 3 |
| SAM credentials | Setup wizard > CIPP Key Vault | Do not enter by hand |
| `SOVRATIS_*` settings | Set by the template | Change only via template or script |
| `DelosApplicationId`, `DelosApplicationSecret`, `DelosRefreshToken` | Web app > Environment variables (secret as Key Vault reference) | DELOS runbook |
| HSM roles, keys | Script | Step 5 |
| Security Domain file, custodian keys | Offline, separate locations | Step 5 |
| GitHub Actions variables (`ACR_NAME`, `WEBAPP_NAME`, `WEBAPP_RESOURCE_GROUP`, `HEALTH_PATH=/api/setup/health`), secrets (`AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`) | GitHub > Settings > Secrets and variables > Actions | Only for the optional ACR pipeline |

## 6. Updating later

1. Publish a new Release (step 1).
2. Update the image: portal > web app > Deployment Center (image tag) > Save > Restart (preferred: touches nothing else), or rerun the template with the new `containerImage`, `updateKeyVaultSecrets=false` and `enableStorageCmk=true`.
3. Check `/api/setup/health`, then sign in with a fresh browser window.

Optional automation: [../docs-sovratis/Runbook-Release-Pipeline.md](../docs-sovratis/Runbook-Release-Pipeline.md).

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| "Access Denied" after sign-in although the `allowedUsers` row is correct | App error while loading feature flags (log: `Error retrieving feature flags … Entity`) | Fixed in release **1.0.1**. Update the image |
| Storage browser: "not authorized to perform this operation using this permission" | Storage browser uses Entra | Grant *Storage Table Data Contributor* or switch to Access key |
| Template: `hsmAdministratorObjectIds` "expected Array but received String" | Old template version | Use the current `sovratis-deploy.json` (text field, comma-separated) |
| Portal rejects `.bicep` | Editor needs the ARM schema | Load the `.json` file |
| Script ends with exit code 2 | HSM not activated | Step 5, activation |
| DELOS "(not configured)" | DELOS credentials missing | Step 7 |
| Web app shows the setup health failing after a restart | Storage or key access | Web app log stream; check the `SOVRATIS_*` settings and the role on `P-rdk` |
| Encrypted rows missing from lists, log "row skipped … could not be decrypted" | Row changed outside the app, or wrong key | Intended fail-closed behavior; see runbook section 4, check 5 |
