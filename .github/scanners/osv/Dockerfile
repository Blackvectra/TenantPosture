# Pin for the OSV-Scanner image the dependency scan runs
# (.github/workflows/osv-scanner.yml). Nothing is built from this file: the job
# reads the FROM line and runs that reference. It is a Dockerfile so
# Dependabot's docker ecosystem (.github/dependabot.yml, this directory, 7-day
# cooldown) moves the tag and digest together when Google publishes a release;
# a digest in a workflow step would never be updated.
#
# The tag names the release; the digest (the multi-platform index) is what
# runs. A tag can be re-pointed, a digest cannot. Bump both together.
FROM ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde
