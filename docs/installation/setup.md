# Installation and Setup

## Prerequisites

- PowerShell 7.6 or later (`pwsh`; the module's floor)
- Windows 10/11 or Windows Server 2019+
- Internet access to Microsoft 365 APIs
- Admin account with permissions listed in [permissions.md](../prerequisites/permissions.md)

---

## Step 1 — Install PowerShell 7

If not already installed:

```powershell
winget install --id Microsoft.PowerShell --version 7.6.11.0 --installer-type wix --source winget
```

Or download from: https://github.com/PowerShell/PowerShell/releases

---

## Step 2 — Install Required Modules

`Install-TPPrerequisites.ps1`, or `tp setup`, does this step once you have the files from Step 3. By hand, in PowerShell 7 (`pwsh`):

```powershell
Install-PSResource -Name Microsoft.Graph.Authentication -Version '[2.38.0,2.99.99]' -Repository PSGallery -AuthenticodeCheck
Install-PSResource -Name ExchangeOnlineManagement       -Version '[3.10.0,3.99.99]' -Repository PSGallery -AuthenticodeCheck
Install-PSResource -Name MicrosoftTeams                 -Version '[8.0.0,8.99.99]'  -Repository PSGallery -AuthenticodeCheck   # optional
```

---

## Step 3 — Clone or Download the Repository

```bash
git clone https://github.com/Blackvectra/TenantPosture.git
cd TenantPosture
```

Or download the ZIP from GitHub → Code → Download ZIP.

---

## Step 4 — Test Connections

Before running a full assessment, verify connections:

```powershell
pwsh -ExecutionPolicy RemoteSigned -File .\Invoke-TPAssessment.ps1 `
     -UserPrincipalName admin@client.com -WhatIfConnections
```

A browser window will open for each service. Sign in with an account that has the required permissions. The tool will confirm each connection and exit without collecting data.

---

## Step 5 — Run Assessment

```powershell
pwsh -ExecutionPolicy RemoteSigned -File .\Invoke-TPAssessment.ps1 `
     -UserPrincipalName admin@client.com
```

Reports are written to `.\output\<TenantDomain>\<Timestamp>-*`.

---

## First Run Notes

- Browser popups appear once per service on first run. Sign in with MFA as prompted.
- DNS lookups are performed against public resolvers — no tenant auth required.
- The tool makes no configuration changes.
- Total run time: 3–8 minutes depending on tenant size and services included.

---

## Updating

```powershell
cd TenantPosture
git pull origin main
```

Or re-download the ZIP and replace the existing folder.
