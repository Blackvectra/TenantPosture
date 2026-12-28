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

3. **Sign, then commit, then tag.** The release workflow checks the commit the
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
   | `package` | Builds `TenantPosture-vX.Y.Z.zip` from the shipped-folder allowlist (`SHIP_DIRS` in `release.yml`, plus the root files `SHIP_ROOT_EXTENSIONS` names; a new folder a root script loads from must be added there, and `Testing/TP.WorkflowSecurity.Tests.ps1` fails until it is; a dot-folder such as `.github/` never ships, because `Compress-Archive` leaves hidden folders out of the zip on Linux, so a file a shipped script reads lives in a listed folder, as the installer's `tools/runtime-xlsx-requirements.txt` and `tools/runtime-pdf-requirements.txt` do) with `FILES.sha256` inside, writes `SHA256SUMS`, attests the archive, checksums, SBOM and installer on a **public** repository only (on a private repository the attestation step is skipped and the release notes say so; `gh attestation verify` has nothing to check), uploads the attestation as a file beside them (so it can be checked without a GitHub account), and creates a **draft** GitHub Release (through the `release` environment) whose notes state the signing result |

5. **Review the draft release** on GitHub — check the generated notes
   (categories come from `.github/release.yml` labels) and that the assets include
   `Install-TenantPosture.ps1` and `TenantPosture-vX.Y.Z.sigstore.json`, then **Publish**.
   The one-line install and `tp update` take the release GitHub marks **latest**, so never
   publish a release without those two assets as latest.

6. **Install it once** from the published release on a Windows computer, with the command in
   `README.md`: the build record can only be checked for real after the release exists.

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
