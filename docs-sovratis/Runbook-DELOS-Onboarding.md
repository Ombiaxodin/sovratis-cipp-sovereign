# DELOS onboarding runbook

Audience: the operator who wants to manage customer tenants that live in the DELOS sovereign cloud.
Related: [deployment/README.md](../deployment/README.md) (step 7), [Get-SovratisCloudCredential.ps1](../backend/Modules/SovratisCloud/Public/Get-SovratisCloudCredential.ps1).

**Status:** written from the code. Never run against a real DELOS tenant. Items marked **[?]** are assumptions to confirm on first use.

## 1. Why this is needed

- **You** sign in to the app with your Global (Entra) account. No DELOS account is needed for that.
- **The app** reaches a DELOS customer tenant through an app registration. An app registered in the Global cloud cannot authenticate against DELOS (`login.microsoftonline.delos.cloud`). DELOS therefore needs **its own app registration, created inside a DELOS tenant**.
- Until that app is configured, the tenant-connect dialog shows **"DELOS (not configured)"** and the entry cannot be selected. This is deliberate (fail closed): the app never falls back to the Global credentials for a sovereign authority, which would send Global secrets to the wrong identity plane.

## 2. Prerequisites

- A **DELOS tenant** where you may register applications (your own management tenant in DELOS). Without one there is no place for the app. **[?: confirm with your DELOS contact how partners obtain this tenant.]**
- The public host name of your web app, for example `https://<webAppName>.azurewebsites.net` (or your custom domain).
- Rights on the web app (to set environment variables) and on the CIPP Key Vault (to write a secret).

## 3. Register the app in DELOS

In the DELOS Entra admin center (not the Global one):

1. *App registrations > New registration*. Name `CIPP-SAM-DELOS`.
2. **Supported account types:** accounts in any organizational directory (multitenant). Customer tenants consent to this app, so single-tenant does not work.
3. **Redirect URIs (Web):**
   - `https://<host>/authredirect`
   - `https://<host>/.auth/callback`

   These are the same two URIs the Global setup wizard registers.
4. **API permissions:** mirror the Global SAM app. The list is in [backend/Config/SAMManifest.json](../backend/Config/SAMManifest.json) (`requiredResourceAccess`): Microsoft Graph and the Exchange/other resources it names. **[?]** Resource app IDs and permission IDs can differ in DELOS, so re-select the permissions by name in the portal instead of importing the manifest, then compare the result with the manifest.
5. *Certificates & secrets > New client secret*. Copy the **value** immediately. Note the expiry date in your calendar: an expired secret makes DELOS unusable.
6. Note the **Application (client) ID**.

## 4. Enter the values

Three environment variables on the web app (Portal > web app > *Environment variables > App settings*):

| Name | Value | Required |
|---|---|---|
| `DelosApplicationId` | client ID from step 3.6 | yes |
| `DelosApplicationSecret` | the secret, **as a Key Vault reference** (below) | yes |
| `DelosRefreshToken` | refresh token for flows without a per-tenant token | optional |

Store the secret in the CIPP Key Vault (`<baseName><suffix>`; the web app identity already has secret access there), as a secret named `delosapplicationsecret`, then set the app setting value to:

```
@Microsoft.KeyVault(SecretUri=https://<cipp-keyvault>.vault.azure.net/secrets/delosapplicationsecret/)
```

Apply, then **restart** the web app. Placeholder values such as `LongApplicationId` or `AppSecret` count as "not configured".

> The template does not set these variables, and a template deployment that carries `siteConfig.appSettings` can **replace the whole settings list** of the web app **[?: confirm on the first redeploy]**. Treat every template redeploy as able to remove them: note the three values, and re-check them after each redeploy. If DELOS is in use, add the three settings to the template before the next redeploy.

## 5. Check

1. Reload the app, open the tenant connect dialog (the one in your screenshot with the *Cloud Environment* selector). **DELOS** must now be selectable (no "(not configured)").
2. Choose DELOS and *Connect to Tenant*. The sign-in window opens at the DELOS authority. A **DELOS customer administrator** signs in and consents.
3. The tenant appears in the list with cloud environment DELOS. API calls for it go to the DELOS hosts from [CloudEnvironments.json](../backend/Config/CloudEnvironments.json) (`graph.microsoft.delos.cloud`, and so on).

## 6. Operations

- **Secret rotation:** create a new secret in DELOS, update the Key Vault secret (new version), restart the web app, delete the old secret.
- **Removing a tenant:** the offboarding action also removes its cloud-environment mapping.
- **Not supported in DELOS:** services that are unavailable there are blocked by the router (`Assert-SovratisServiceSupported`) instead of silently calling Global.

## 7. Unverified items

1. How a partner obtains a DELOS tenant for app registrations.
2. Whether permission and resource IDs in `SAMManifest.json` are identical in DELOS.
3. The DELOS host names in `CloudEnvironments.json` against the live environment.
4. The management tenant stays in global Azure (`*.azure.net`): this is a decision, not an open question. Only customer-tenant access uses DELOS.
