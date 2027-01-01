#Requires -Version 7.6
#
# TP.NetworkEgress.Tests.ps1
#
# Locks down the tool's outbound network surface. Exists because an older
# version fetched a public Tor exit-node list from a Tor Project host
# on every Email-IR run — a connection to Tor infrastructure that
# Microsoft Defender / Cortex XDR / CrowdStrike flag as "malicious_tor_access"
# on the OPERATOR'S OWN endpoint. That fetch was removed in commit a614ca3,
# but nothing stopped it from being reintroduced. This suite makes the
# removal permanent and pins the allowed egress list so a new outbound host
# is a deliberate, reviewed change — never a surprise EDR alert on a client
# or operator machine.
#
# A read-only assessment tool has a small, auditable egress surface. If a
# host needs adding, add it to $AllowedEgressHosts below IN THE SAME PR that
# introduces the call, with a comment explaining why.

Describe 'Network egress surface' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        # All .ps1/.psm1 source, excluding tests and any output/.git.
        $script:SourceFiles = Get-ChildItem -Path $script:RepoRoot -Recurse -File -Include '*.ps1','*.psm1' |
            Where-Object { $_.FullName -notmatch '[\\/](Testing|output|\.git)[\\/]' }

        # Hosts the tool is permitted to contact. Everything read-only /
        # documented. Tor infrastructure is deliberately absent.
        $script:AllowedEgressHosts = @(
            'graph.microsoft.com'         # Microsoft Graph (all collectors)
            # US Government clouds, only with -Environment gcchigh or dod (Lib/Get-TPCloudEnvironment.ps1). Learn, "National cloud deployments" and "Connect to Security & Compliance PowerShell".
            'graph.microsoft.us'                         # Graph, GCC High
            'dod-graph.microsoft.us'                     # Graph, DoD
            'login.microsoftonline.us'                   # auth, GCC High and DoD
            'ps.compliance.protection.office365.us'      # Security & Compliance PowerShell, GCC High
            'l5.ps.compliance.protection.office365.us'   # Security & Compliance PowerShell, DoD
            # The non-Graph services of the US Government clouds (Lib/Get-TPCloudEnvironment.ps1, "THE NON-GRAPH HOSTS OF EACH CLOUD").
            # Shipped as documented, not yet confirmed on a live tenant (docs/TP-LIVE-VALIDATION.md).
            'api-gcc.securitycenter.microsoft.us'        # Defender for Endpoint API and token audience, GCC (Learn, "Microsoft Defender for Endpoint for US Government customers")
            'api-gov.securitycenter.microsoft.us'        # Defender for Endpoint API and token audience, GCC High and DoD (same page)
            'management.usgovcloudapi.net'               # Azure Resource Manager, Azure Government (Learn, "Compare Azure Government and global Azure")
            'gov.api.bap.microsoft.us'                   # Power Platform admin API, GCC (Microsoft.PowerApps.Administration.PowerShell endpoint table)
            'high.api.bap.microsoft.us'                  # Power Platform admin API, GCC High (same table)
            'api.bap.appsplatform.us'                    # Power Platform admin API, DoD (same table)
            'gov.service.powerapps.us'                   # Power Platform token audience, GCC (same table; no request is sent to it)
            'high.service.powerapps.us'                  # Power Platform token audience, GCC High (same table; no request is sent to it)
            'service.apps.appsplatform.us'               # Power Platform token audience, DoD (same table; no request is sent to it)
            'login.microsoftonline.com'   # auth
            'outlook.office365.com'        # Exchange Online
            'api.bap.microsoft.com'        # Power Platform admin API
            'service.powerapps.com'        # Power Platform token audience
            'api.security.microsoft.com'   # Defender for Endpoint machines API (GET, Machine.Read.All, device counts for INT-2.1 context)
            'api.securitycenter.microsoft.com' # Defender for Endpoint token audience (Get-TPResourceToken; no request is sent to it)
            'management.azure.com'         # Azure Resource Manager token audience (Get-TPResourceToken, for a later read-only ARM collector)
            'storage.azure.com'            # Blob Storage token audience (Cloud/ runbook, managed identity); the upload itself goes to <account>.blob.core.windows.net, built from a parameter
            'www.powershellgallery.com'    # module install (setup only)
            'pypi.org'                     # openpyxl install through pip (setup only); also the SBOM's distribution reference
            'rdap.org'                     # IP geolocation / ASN (sign-in triage)
            'crt.sh'                       # Certificate Transparency (DNS checks)
            'cloudflare-dns.com'           # DNS-over-HTTPS resolver (Resolve-TPDns, DNS email-auth)
            'dns.google'                   # DNS-over-HTTPS fallback resolver
            'aka.ms'                        # Microsoft doc redirects
            'timestamp.digicert.com'       # Authenticode timestamp (release signing)
            'timestamp.sectigo.com'        # Authenticode timestamp (release signing)
            'timestamp.acs.microsoft.com'  # Authenticode timestamp, Azure Artifact Signing (Build/Invoke-TPReleaseSigning.ps1, release workflow only)
            'api.nuget.org'                # the two signing packages pinned by hash in Build/signing-tools.psd1 (release workflow only)
            'eus.codesigning.azure.net'    # Azure Artifact Signing, an example region in that script's help; the real endpoint is a parameter (release workflow only)
            'api.anthropic.com'            # Optional AI commentary (Invoke-TPAIAnalysis.ps1, ADR 0002): only with -Send, a config outside the repo that enables it and the operator's own key; never during an assessment (SECURITY.md). Also the development-time code review (tools/Invoke-TPCodeReview.ps1, Message Batches): repository source only, only with -Action Submit or Collect
        )
    }

    It 'No source file contacts Tor infrastructure (the Tor Project host or its bulk exit list)' {
        # Comments are allowed to REFERENCE it (removal notes explain why it's
        # gone); a non-comment source line that names it is a live fetch
        # sneaking back in.
        # The pattern is assembled from pieces so this file does not itself
        # contain the host name a keyword scan would flag.
        $torRx = ('to' + 'rproject') + '|' + ('to' + 'rbulk' + 'exitlist')
        $offenders = [System.Collections.Generic.List[string]]::new()
        foreach ($f in $script:SourceFiles) {
            $n = 0
            foreach ($line in (Get-Content -LiteralPath $f.FullName)) {
                $n++
                $trimmed = $line.TrimStart()
                if ($trimmed.StartsWith('#')) { continue }   # comment — allowed
                if ($line -imatch $torRx) {
                    $offenders.Add(('{0}:{1}: {2}' -f $f.Name, $n, $line.Trim()))
                }
            }
        }
        $offenders -join "`n" | Should -BeNullOrEmpty -Because 'contacting Tor Project hosts trips malicious_tor_access on the operator/client endpoint — standalone Tor-exit detection was removed from the tool entirely rather than reworked around it'
    }

    It 'Every hard-coded https host in source is on the allow-list' {
        $rx = [regex]'https?://([a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,})'
        $seen = [System.Collections.Generic.Dictionary[string,string]]::new()
        foreach ($f in $script:SourceFiles) {
            $n = 0
            foreach ($line in (Get-Content -LiteralPath $f.FullName)) {
                $n++
                $trimmed = $line.TrimStart()
                if ($trimmed.StartsWith('#')) { continue }
                foreach ($m in $rx.Matches($line)) {
                    $egressHost = $m.Groups[1].Value.ToLowerInvariant()
                    # Ignore schema/spec/doc URLs that are never fetched at runtime.
                    if ($egressHost -match 'schema|w3\.org|json-schema|oasis|sarif|example\.|contoso|learn\.microsoft|github') { continue }
                    if (-not $seen.ContainsKey($egressHost)) { $seen[$egressHost] = ('{0}:{1}' -f $f.Name, $n) }
                }
            }
        }
        $unlisted = @($seen.Keys | Where-Object { $_ -notin $script:AllowedEgressHosts } | Sort-Object)
        ($unlisted | ForEach-Object { '{0}  (first seen {1})' -f $_, $seen[$_] }) -join "`n" |
            Should -BeNullOrEmpty -Because 'a new outbound host must be added to $AllowedEgressHosts in the same PR, with justification — this is how we keep the egress surface auditable and EDR-quiet'
    }
}
