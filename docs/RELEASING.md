# Releasing TenantPosture

How to cut a release. The release pipeline (`.github/workflows/release.yml`)
fires **only on tags matching `v*`** — e.g. `v4.13.0`. Tags without the `v`
prefix (like the early `4.12.0`-style tags on the NLS repo) never trigger it,
which is why historical releases shipped without SBOM/integrity verification
or checksummed assets.

## Checklist

1. **Land everything on `main`.** All release content merges via PR with CI
   green (full Pester suite, PSScriptAnalyzer, schema validation, secret scan).

2. **Update the version in one commit** (`Testing/TP.DocAccuracy.Tests.ps1` fails while they differ):
   - `TenantPosture.psd1` → `ModuleVersion`
   - `CLAUDE.md` header → `**Version:**`
   - the last line of `README.md` and of `SECURITY.md`
   - `CHANGELOG.md` → move `## Unreleased` content under the new
     `## vX.Y.Z (YYYY-MM-DD)` heading, dated the day you tag, with what an
     operator must do before upgrading at the top

3. **Tag, or sign, commit and tag.** With Azure Artifact Signing set up (below), the
   workflow signs the release itself: tag the unsigned commit as for an unsigned release
   and skip the block that follows. Never do both: the signing job refuses files that
   already carry a signature.

   To sign with a certificate you hold instead, the release workflow checks the commit the
   tag points at, never a working tree, so a signed release means the signed
   files are committed before the tag exists.

   ```powershell
   git status --porcelain --untracked-files=no   # must print nothing (stash a populated Config/clients.json)
   .\Build\Sign-Release.ps1            # signs, writes the manifests, builds the catalog
   git add -u -- '*.ps1' '*.psm1' '*.psd1' '*.ps1xml'   # only what signing changed
   git add -- tools/integrity-manifest.txt TenantPosture.cat
   git status --short                  # nothing but signed scripts, the manifest, the catalog
   git commit -m "Sign vX.Y.Z"
   git tag -a vX.Y.Z -m "vX.Y.Z"      # must equal the manifest's ModuleVersion
   git push origin main vX.Y.Z
   ```

   For an **unsigned** release there is nothing to sign or commit: the version
   bump from step 2 is the release. Tag it and push both refs; the release
   notes will say "Unsigned release", and `TP_REQUIRE_SIGNED` must be unset.

   ```powershell
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin main vX.Y.Z
   ```

   Never `git add -A` for this commit: `Config/clients.json` is a tracked file an
   operator workstation fills with real tenant data, and it would ride into the
   release commit and the archive.

   Repository variables: `TP_SIGNING_THUMBPRINT` (the self-signed cert's SHA-1
   thumbprint; a hosted runner trusts no self-signed root, so only that pinned
   signer is accepted) and, once every release is signed, `TP_REQUIRE_SIGNED`
   = `true` to fail the pipeline on any unsigned script.

4. **The pipeline runs automatically:**
   | Job | Does |
   |---|---|
   | `sbom` | Generates the CycloneDX SBOM from the manifest's required modules |
   | `authenticode` | Verifies a committed integrity manifest, the Authenticode status of the shipped scripts (fails on tamper signals; unsigned is reported, or fails under `TP_REQUIRE_SIGNED`) and, when the commit carries `TenantPosture.cat`, the signed catalog over every tracked file, so the JavaScript, HTML and configuration that ship are covered too; under `TP_REQUIRE_SIGNED` the catalog is required |
   | `stage` | Copies the files that ship into one tree |
   | `sign`, `verify-signature` | Only with `TP_RELEASE_SIGNING` = `azure`: sign that tree, then check it in a job that cannot sign |
   | `package` | Builds `TenantPosture-vX.Y.Z.zip` from the shipped-folder allowlist (`SHIP_DIRS` in `release.yml`, plus the root files `SHIP_ROOT_EXTENSIONS` names; a new folder a root script loads from must be added there, and `Testing/TP.WorkflowSecurity.Tests.ps1` fails until it is; a dot-folder such as `.github/` never ships, because `Compress-Archive` leaves hidden folders out of the zip on Linux, so a file a shipped script reads lives in a listed folder, as the installer's `tools/runtime-xlsx-requirements.txt` and `tools/runtime-pdf-requirements.txt` do) with `FILES.sha256` inside, writes `SHA256SUMS`, attests the archive, checksums, SBOM and installer on a **public** repository only (on a private repository the attestation step is skipped and the release notes say so; `gh attestation verify` has nothing to check), uploads the attestation as a file beside them (so it can be checked without a GitHub account), and creates a **draft** GitHub Release (through the `release` environment) whose notes state the signing result |

5. **Review the draft release** on GitHub — check the generated notes
   (categories come from `.github/release.yml` labels) and that the assets include
   `Install-TenantPosture.ps1` and `TenantPosture-vX.Y.Z.sigstore.json`, then **Publish**.
   The one-line install and `tp update` take the release GitHub marks **latest**, so never
   publish a release without those two assets as latest.

6. **Install it once** from the published release on a Windows computer, with the command in
   `README.md`: the build record can only be checked for real after the release exists.

## Signing with Azure Artifact Signing

Off until the repository variable `TP_RELEASE_SIGNING` is `azure`. Microsoft holds the
private key; this repository stores no key, certificate or secret. Not yet run against a
real account: rehearse it (step 6) before a release depends on it.

1. **Azure.** Create an Artifact Signing account, complete the identity validation, and
   create a **Public Trust** certificate profile
   ([quickstart](https://learn.microsoft.com/azure/artifact-signing/quickstart)). The
   validated name is the publisher Windows shows.
2. **Identity.** Create an app registration with no client secret. Give it one role,
   *Artifact Signing Certificate Profile Signer*, on the certificate profile alone:

   ```powershell
   az role assignment create --assignee <client-id> --role "Artifact Signing Certificate Profile Signer" --scope "/subscriptions/<subscription>/resourceGroups/<group>/providers/Microsoft.CodeSigning/codeSigningAccounts/<account>/certificateProfiles/<profile>"
   ```

3. **Trust.** Add one federated credential to it: issuer
   `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange`,
   subject `repo:Blackvectra/TenantPosture:environment:release-signing`. GitHub adds
   owner and repository IDs to the subject for some repositories
   ([GitHub's reference](https://docs.github.com/en/actions/reference/security/oidc));
   if the sign-in fails, the error names the subject to use.
4. **GitHub environment** `release-signing` (Settings, Environments): add yourself as
   required reviewer, allow only `main` and tags `v*`, and set these environment variables:

   | Variable | Value |
   |---|---|
   | `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` | the app registration's IDs |
   | `TP_SIGNING_ENDPOINT` | the account's regional endpoint, e.g. `https://eus.codesigning.azure.net` |
   | `TP_SIGNING_ACCOUNT`, `TP_SIGNING_PROFILE` | the account and certificate profile names |

5. **Repository variables:** `TP_RELEASE_SIGNING` = `azure`, and `TP_SIGNER_EKU` = the
   certificate profile's own Extended Key Usage value (`1.3.6.1.4.1.311.97.` and more
   numbers). If you do not know it, set `1.3.6.1.4.1.311.97.0.0.0`: the first rehearsal then
   fails in `verify-signature` and names the EKUs it found. Use the long one, not
   `1.3.6.1.4.1.311.97.1.0`, which every customer's certificate carries. Artifact Signing replaces its certificates every
   day, so this value, not a thumbprint, says who signed. It changes only if the profile is
   deleted and created again.
6. **Rehearse.** Actions, Release, Run workflow, on `main`. It signs and checks everything
   and publishes nothing. Then download the `release-tree-signed` artifact and check one
   file on a Windows computer with `Get-AuthenticodeSignature`.

After the first signed release, update the sentences in `README.md` and
`Install-TenantPosture.ps1` that say the scripts are not signed.

## Client verification

Ship the `SHA256SUMS` line with any zip you hand to a client:

```powershell
(Get-FileHash .\TenantPosture-v4.13.0.zip -Algorithm SHA256).Hash
# must match the value in SHA256SUMS
```

## Rules

- Tags are immutable once published — never move or delete a released tag
  (enforce with a tag ruleset: Settings → Rules → New tag ruleset →
  target `v*` → block deletion + non-fast-forward).
- Version bumps to the pinned dependency ranges in the manifest
  (`Microsoft.Graph.Authentication` < 3.0, `ExchangeOnlineManagement` < 4.0)
  are their own PR with a full-suite run — never part of a release commit.
