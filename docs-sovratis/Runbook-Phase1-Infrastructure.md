# Sovratis Phase 1 infrastructure runbook

Script: [infra-sovratis/Deploy-SovratisInfrastructure.ps1](../infra-sovratis/Deploy-SovratisInfrastructure.ps1)
Audience: the engineer/operator provisioning the target environment, plus the HSM key custodians.

**Start here:** [deployment/README.md](../deployment/README.md) is the end-to-end guide (which file is used where, in which order). This runbook is the detail for the key plane. DELOS customer tenants: [Runbook-DELOS-Onboarding.md](Runbook-DELOS-Onboarding.md).

**Status (first live run, 2026-11-29):** the template was deployed and the script ran to completion against a real tenant: HSM activated, `sov-kek` and `sov-storage-cmk` created, local roles assigned, storage CMK enabled, first Root Data Key provisioned, verification 10 of 10 PASS. The app then wrote encrypted rows (`sov1.` in `CippReportingDB.Data`) and read them back, which proves wrap and unwrap through the HSM end to end. Still open: live checks 4 to 7 in section 4, key rotation, a restore drill from the Security Domain. Release **1.0.0 contained a bug** that locked every user out; **use 1.0.1 or newer**.

## 1. What gets built

```
                    +-----------------------------+
 Function App MI -->| Managed HSM  <prefix>-hsm   |  Local RBAC, per key:
   (system)         |   sov-kek          (RSA-HSM)|  Function App -> Crypto Service Encryption User (/keys/sov-kek)
                    |   sov-storage-cmk  (RSA-HSM)|  Storage UAMI -> Crypto Service Encryption User (/keys/sov-storage-cmk)
                    +-----------------------------+
 Function App MI -->| Key Vault  <prefix>-rdk     |  Function App -> Key Vault Secrets User (READ ONLY)
                    |   secret sovratis-rdk-v1    |  Operator/pipeline -> Secrets Officer (temporary)
                    +-----------------------------+
 Function App ----->| Storage  <prefix>st         |  Table/queue: account-scoped key, wrapped by sov-storage-cmk
                    +-----------------------------+
```

Two independent keys protect two layers (the "double key"): `sov-kek` guards the application-layer root key; `sov-storage-cmk` guards storage-layer encryption. The Function App can use only `sov-kek`, and can only read the RDK vault, so it cannot create or replace root keys.

## 1a. Shortcut: create most of it with the template

[deployment/sovratis-deploy.bicep](../deployment/sovratis-deploy.bicep) creates, in one deployment: web app, plan, CIPP key vault, **Managed HSM (unactivated), key-plane vault, storage account with account-scoped table key, storage identity, the read-only role for the web app, and all `SOVRATIS_*` app settings** (including `AzureWebJobsStorage` on the new account). Use it instead of `cipp-deploy.json`. Parameter notes: `hsmAdministratorObjectIds` is **one text field**, comma-separated (the portal passes arrays as strings); `updateKeyVaultSecrets` must be `false` after the first deployment; `containerImage` is `DOCKER|ghcr.io/ombiaxodin/sovratis-cipp-sovereign:<version>`:

```powershell
# Portal: 'Deploy a custom template' > 'Build your own template' > Load file: deployment/sovratis-deploy.json
# (the portal editor rejects .bicep). That JSON was translated by hand from the Bicep; to regenerate it from the Bicep:
az bicep build --file deployment/sovratis-deploy.bicep
az deployment group what-if -g <rg> --template-file deployment/sovratis-deploy.bicep `
    --parameters namePrefix=sovprod hsmAdministratorObjectIds='<oid>'
```

It does **not** replace the script. Three things cannot be done in a template, so run the script **once** afterwards (it skips everything the template created; use the same `-NamePrefix`, the same resource group, `-FunctionAppName` = output `webAppName`):

1. HSM activation: a Security Domain quorum ceremony with human custodians.
2. HSM keys and Managed HSM *local* RBAC: data plane, and keys need an activated HSM.
3. The first Root Data Key.

A template deployment can replace the web app's whole app-settings list **[?]**, so re-check settings you added by hand (for example the DELOS variables) after any redeploy.

After the script, optionally redeploy the template with `enableStorageCmk=true` (instead of the script's own CMK step) and **keep it true on every later deployment**, or the storage encryption resets to Microsoft-managed keys. The template has not been compiled or deployed yet; build and run `what-if` first.

---

## 2. Before you start

| Item | Detail |
|---|---|
| Azure CLI | 2.60 or newer, `az login` done. For a sovereign cloud run `az cloud set --name <cloud>` first. |
| App | The CIPP-NG **Web App for Containers** (not a Function App) exists, **system-assigned identity enabled** (`az webapp identity assign`). Parameter `-FunctionAppName` (alias `-AppName`) takes its name. |
| Operator rights | Owner or (Contributor + User Access Administrator) on the resource group; permission to read Entra object IDs. |
| HSM administrators | 1+ Entra object IDs (use a group-backed break-glass principal). Set at creation. |
| Custodians | **3 or more** people, each generating an RSA key pair and a certificate (`.cer`) on their own machine. Private keys never leave them. Quorum 2 of 3 with 2048-bit RSA certificates was accepted on the live run. Create the certificates **locally** (`openssl req -newkey rsa:2048 -nodes -keyout custodianN.key -x509 -days 365 -out custodianN.cer`), not in Cloud Shell. |
| Cost | A Managed HSM bills hourly from creation. Do not create "to try" and forget it. |

**Open question to settle first:** the code pins `*.managedhsm.azure.net` and `*.vault.azure.net`. The script prints the cloud's actual DNS suffixes in step 0. If the DELOS cloud uses different suffixes, stop: the provider and store need a configurable suffix (small code change) before anything works.

## 3. Procedure

1. **Dry run.**
   ```powershell
   ./infra-sovratis/Deploy-SovratisInfrastructure.ps1 -SubscriptionId <id> -ResourceGroup rg-sov-prod -Location <region> `
       -NamePrefix sovprod -FunctionAppName <fa> -HsmAdministratorObjectIds <oid> -WhatIf
   ```
2. **Create everything up to activation** (same command without `-WhatIf`). It creates the resource group, the storage identity and the HSM, then stops with exit code 2 because the HSM is not activated yet. HSM provisioning can take 20+ minutes; re-run until it reports activation is needed.
3. **Activation ceremony (Security Domain).** Run it from a **local terminal**. If you use Cloud Shell the session can end between activation and download and the Security Domain is lost (this happened once; the HSM was empty, so nothing else was lost). With all custodians present:
   ```powershell
   ./infra-sovratis/Deploy-SovratisInfrastructure.ps1 <same parameters> -ActivateHsm `
       -SecurityDomainCertificates c1.cer,c2.cer,c3.cer -SecurityDomainQuorum 2
   ```
   The script writes `sovratis-hsm-security-domain.json`. **Download it and check it opens before anything else.** **Move it off the machine immediately** and store it separately from the custodians' private keys. The file plus a quorum of private keys is the only recovery path. Without them, losing the HSM means losing every key, and so all encrypted data.
4. **Run to completion** (the same command, again). Idempotent (re-runs report "already assigned" and "exists"). The operator receives **Managed HSM Crypto User** to create the keys: Administrator and Crypto Officer cannot list or create keys. It creates the two keys, the HSM role assignments, the RDK vault and its read-only role, then the storage account (account-scoped table key) and enables CMK.
5. **Apply app settings** by adding `-ConfigureFunctionAppSettings` (restarts the app), or set them by hand:
   `SOVRATIS_ENC_PROVIDER=AzureManagedHsm`, `SOVRATIS_KEK_REF=https://<hsm>.managedhsm.azure.net/keys/sov-kek`, `SOVRATIS_RDK_VAULT=<prefix>-rdk`, `SOVRATIS_ENC_MODE=Enforce`.
6. **Point `AzureWebJobsStorage` at the new storage account** (manual, deliberately not scripted: it re-targets the entire app). Greenfield only; no data migration.
7. **Provision the first Root Data Key** with an operator identity (never the Function App): add `-ProvisionRootKey`. It grants you temporary wrap and secret-write rights, generates the key, wraps it in the HSM and stores `sovratis-rdk-v1` in the RDK vault. Then revoke: `-RevokeOperatorGrants` (removes Crypto User, the wrap role and Secrets Officer; the Administrator role stays). Check afterwards with `az keyvault role assignment list --hsm-name <hsm> --scope /`, `--scope /keys/sov-kek` and `--scope /keys/sov-storage-cmk`. The default scope is `/` only, and the *Principal* column shows the **client ID**, not the object ID.
8. **Verification** runs at the end of every run and prints PASS/FAIL for: HSM purge protection; both keys RSA-HSM with wrap/unwrap only; app can unwrap with `sov-kek`; RDK vault purge protection + RBAC; app is read-only on the vault and holds no write role; storage uses CMK, table key type `Account`, HTTPS-only, TLS 1.2.

## 4. Live integration test (the point of this runbook)

Run from the deployed Function App (managed identity), in this order. Each confirms an item the code marks **[?]**:

| # | Check | Confirms |
|---|---|---|
| 1 | `Invoke-SovratisEncryption -Operation Health` returns `Healthy = True`, `RootKeyProvisioned = True` | HSM **token audience** `https://managedhsm.azure.net` and **api-version 7.4** (key GET + unwrap), Key Vault read via MI |
| 2 | Encrypt then Decrypt a probe with `Context @{TenantId=...; Purpose=...}` | wrap/unwrap path, root key cache |
| 3 | Write and read a `CippReportingDB` row and an `ApiClients` row via the normal wrappers; inspect the raw table (Storage Explorer) | `sov1.` envelopes at rest, plaintext in the API |
| 4 | From the Function App identity attempt to write a secret in the RDK vault | must be **denied** |
| 5 | Edit `ApiClients.Role` directly in the table, then load the client | row must be **dropped** (denied), error names the row, no value |
| 6 | Rotate: create a new `sov-kek` key version | old RDK still unwraps (blob is pinned to its version); new RDK needs `Initialize-SovratisRootKey` |
| 7 | Confirm the storage account's table encryption shows customer-managed key from `sov-storage-cmk` | CMK + account-scoped key on Tables |

If 1 fails with HTTP 401/403 the audience or the role scope is wrong; with 400/404 suspect the api-version or key URL. The provider reports only the HTTP status, never bodies.

## 5. Operational notes

* **Table access in the portal.** The storage account sets `defaultToOAuthAuthentication`, so Storage browser uses Entra. Grant *Storage Table Data Contributor* to whoever edits tables (for example `allowedUsers`), or switch the browser to *Access key*.
* **Health endpoint.** The web app's health check is `/api/setup/health`. Use the same path for `HEALTH_PATH` in the release pipeline.
* **Encrypted tables are not editable by hand.** `CippReportingDB.Data` and `ApiClients.Role/IPRange` hold `sov1.` envelopes. A row edited outside the app is dropped on read (check 5 above). Rows of other tables, such as `allowedUsers`, are plain.

* **Crypto-shredding.** Deleting a tenant's salt row (`TenantProperties`, RowKey `EncSalt`) makes that tenant's encrypted data unreadable. Tenant keys use the partition key as written, so **both the GUID and the domain-name partition keys** for a tenant must have their salts purged. Deliberate, logged, two-step; never automatic.
* **Root key rotation.** `Initialize-SovratisRootKey` (no `-Id`) creates the next version; new writes use it, old versions stay readable.
* **Phase 2 external HSM.** Add the second wrap to the root-key blob and `SOVRATIS_ENC_EXTRA_WRAPS`; no data re-encryption.
* **Do not** grant the Function App `Managed HSM Crypto User`/`Officer`, any RDK-vault write role, or Contributor on either resource. Step 10 fails if it holds one on the vault.
* **Network.** Both resources default to public access (`-PublicNetworkAccess`); production should move them behind private endpoints and set `Disabled`. Private endpoints and DNS are not created by this script.
* **Teardown.** HSM and vault have purge protection. Deleting them only soft-deletes for the retention period (90 days) and the name stays reserved. Never delete the HSM without a decision on the data it protects.

## 6. Verification status of the former open items

| # | Item | Status |
|---|---|---|
| 1 | Managed HSM token audience (`https://managedhsm.azure.net`) and data-plane api-version (`7.4`) | **Confirmed**: the operator wrapped the root key, and the web app unwrapped it and decrypted cached rows |
| 2 | Security Domain minimum custodians and quorum | **Confirmed** for 3 certificates, quorum 2, RSA 2048. Whether the download can be repeated on an already activated HSM is **unknown** |
| 3 | Which role creates keys | **Answered**: Managed HSM Crypto User. Administrator and Crypto Officer cannot |
| 4 | Account-scoped table/queue key type | **Confirmed** by the template (verification PASS: table key type `Account`) |
| 5 | Storage CMK on a Managed HSM key | **Confirmed** (CMK accepted). Automatic following of new key versions: **not tested** |
| 6 | DNS suffixes of the DELOS cloud vs the pinned Azure suffixes | **Open** (the management plane stays in global Azure by decision). The script prints an empty HSM suffix in step 0: display bug, the real URI is correct |
| 7 | Pricing and regional availability | **Open**; deployed in westeurope |

Script defects found and fixed on the live run: wrong role for key creation, an activated HSM misread as not activated, role assignments never recognised (flat az output), the operator's Azure role assigned with the wrong principal type, and a dry run that always reported the HSM as activated.
