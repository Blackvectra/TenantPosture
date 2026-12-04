# Pin for the Trivy image the OSS Scanner image job scans with
# (.github/workflows/oss-scanner-image.yml). Nothing is built from this file:
# the job reads the FROM line and runs that reference. It is a Dockerfile so
# Dependabot's docker ecosystem (.github/dependabot.yml, this directory, 7-day
# cooldown) moves the tag and digest together when Aqua publishes a release;
# a digest in a workflow step would never be updated. Scan results are only as
# current as the scanner, so this pin is kept current like the others.
#
# The tag names the release; the digest is what runs. A tag can be re-pointed,
# a digest cannot. Bump both together.
FROM docker.io/aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
