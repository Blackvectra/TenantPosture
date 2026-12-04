# syntax=docker/dockerfile:1
#
# OSS Scanner build for TenantPosture (https://red.anthropic.com/oss-scanner/).
#
# Network access is available during this build and removed afterwards: the
# scan runs fully offline, so every module and package the tests need is
# installed here. The image carries the repository at /src, the module imported
# once to prove it loads, and the full Pester suite run the way CI runs it.
#
# Local check:  docker build -f .oss-scanner/Dockerfile -t tenantposture .
#               docker run --rm --network none tenantposture \
#                 pwsh -NoProfile -File ./tools/Invoke-TPTestGate.ps1

# The base image by digest (dotnet/sdk 10.0-noble as of 2026-12-04): a tag can
# be re-pointed at a different image; a digest cannot. The tool requires
# PowerShell 7.6 (TenantPosture.psd1 PowerShellVersion). Microsoft publishes no
# 7.6 tag in mcr.microsoft.com/powershell; its support-lifecycle page points to
# the .NET SDK images, which carry the current PowerShell (7.6 on .NET 10). The
# build below imports the module, whose files all say #Requires -Version 7.6,
# so an image with an older PowerShell fails the build rather than the scan.
FROM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:cf3f65c82e25016f002204a1940137934f5a368b4fa7084b6b744b08a4832eff

ENV DEBIAN_FRONTEND=noninteractive \
    POWERSHELL_TELEMETRY_OPTOUT=1 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1

# git: the Markdown check lists tracked files. python3 + openpyxl: the XLSX
# publishers (compliance matrix, NIST matrix, SSP); without openpyxl those
# tests skip. yamllint: the workflow and config lint. Both by exact version and
# SHA-256 (.oss-scanner/requirements.txt), wheels only. The base image's own
# packages are upgraded first: the digest pins what the image starts from, and
# the upgrade brings in Ubuntu's security fixes published since, so a scan
# never runs on a system with known unpatched packages.
COPY .oss-scanner/requirements.txt /tmp/oss-requirements.txt
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends git ca-certificates python3 python3-pip \
 && rm -rf /var/lib/apt/lists/* \
 && pip3 install --no-cache-dir --break-system-packages --require-hashes --only-binary=:all: -r /tmp/oss-requirements.txt

# Pester and PSScriptAnalyzer at the versions CI pins, each package checked
# against its SHA-256 in tools/pinned-modules.psd1 before it is extracted.
COPY tools/Install-TPPinnedModule.ps1 tools/pinned-modules.psd1 /tmp/tp-tools/
RUN pwsh -NoProfile -File /tmp/tp-tools/Install-TPPinnedModule.ps1 -Name Pester -Destination /usr/local/share/powershell/Modules \
 && pwsh -NoProfile -File /tmp/tp-tools/Install-TPPinnedModule.ps1 -Name PSScriptAnalyzer -Destination /usr/local/share/powershell/Modules

COPY . /src
WORKDIR /src

# Build. There is no compile step: the module is dot-sourced PowerShell. The
# build is therefore "the module imports, and the export lists agree with the
# manifest". Either failing fails the image.
RUN pwsh -NoProfile -File ./tools/Sync-ExportedFunctions.ps1 -Validate \
 && pwsh -NoProfile -Command ' \
      $ErrorActionPreference = "Stop"; \
      Import-Module ./TenantPosture.psm1 -Force; \
      "TenantPosture {0} on pwsh {1}: {2} functions exported" -f $TPAssessmentVersion, $PSVersionTable.PSVersion, (Get-Command -Module TenantPosture).Count'

# Tests, through the same gate CI uses (tools/Invoke-TPTestGate.ps1: every
# test file must parse, tests must run, nothing may fail). The real web server
# context needs Pode and is skipped here, as on the Ubuntu CI job; it runs on
# the Windows CI job. A failing test does not stop the build, so the scanner can
# still run against a tree with a regression; instead the gate's exit code, its
# log and the NUnit results are kept in /oss-test, and the image-build workflow
# (.github/workflows/oss-scanner-image.yml) fails the check on anything but 0.
RUN mkdir -p /oss-test \
 && pwsh -NoProfile -File ./tools/Invoke-TPTestGate.ps1 -ResultPath /oss-test/pester-results.xml > /oss-test/test.log 2>&1; \
    echo $? > /oss-test/exit-code; \
    tail -n 40 /oss-test/test.log; \
    echo "Test gate exit code: $(cat /oss-test/exit-code)"

# The scanner runs this image as a user, not as root (Trivy DS-0002: a process
# in a root container that finds a runtime escape is root on the host). The
# build steps above run as root and are finished; the scan only needs to read
# /src and run pwsh, and PowerShell wants a writable home for its own cache.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin scanner
USER scanner

CMD ["pwsh", "-NoProfile"]
