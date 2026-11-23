#!/usr/bin/env python3
"""PreToolUse hook: refuse a force-push to a branch that is the head of an open pull request.

--force-with-lease only checks that the remote branch is where the local copy last saw it;
it knows nothing about pull requests. On 2026-11-23 an agent reset a session branch to main
and force-pushed it while it still carried open PR 275, replacing that PR's commits.

Reads the Bash tool call as JSON on stdin. Exit 0 allows the call; exit 2 blocks it and the
stderr text goes back to the agent. Fails closed: when the open-PR lookup cannot be made,
the force-push is blocked and the person can run it themselves.
"""
import json
import re
import shlex
import subprocess
import sys

FORCE = re.compile(r"^(--force|--force-with-lease(=.*)?|--force-if-includes|-f|-[a-zA-Z]*f[a-zA-Z]*)$")


def block(msg):
    sys.stderr.write(msg + "\n")
    sys.exit(2)


def run(args):
    return subprocess.run(args, capture_output=True, text=True, timeout=30)


def branches_of(argv):
    """Remote branch names a `git push` argv writes to."""
    rest = [a for a in argv if not a.startswith("-")]
    refspecs = rest[1:]  # rest[0] is the remote
    if not refspecs:
        cur = run(["git", "rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
        return [cur] if cur and cur != "HEAD" else []
    out = []
    for spec in refspecs:
        dst = spec.lstrip("+").split(":")[-1]
        dst = re.sub(r"^refs/heads/", "", dst)
        if dst:
            out.append(dst)
    return out


def main():
    try:
        cmd = json.load(sys.stdin).get("tool_input", {}).get("command", "")
    except (ValueError, AttributeError):
        sys.exit(0)
    for part in re.split(r"&&|\|\||;|\n", cmd):
        try:
            argv = shlex.split(part)
        except ValueError:
            continue
        while argv and argv[0] != "git":
            argv.pop(0)
        if len(argv) < 2:
            continue
        # skip `git -c k=v ...` options to find the subcommand
        i = 1
        while i < len(argv) and argv[i].startswith("-"):
            i += 2 if argv[i] in ("-c", "-C") else 1
        if i >= len(argv) or argv[i] != "push":
            continue
        args = argv[i + 1:]
        forced = any(FORCE.match(a) or a.startswith("+") for a in args)
        if not forced:
            continue
        url = run(["git", "remote", "get-url", "origin"]).stdout.strip()
        m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(\.git)?$", url)
        if not m:
            block(f"Force-push blocked: could not tell which GitHub repository origin is ({url!r}), so open pull requests could not be checked. Run it yourself if it is intended.")
        repo = m.group(1)
        for br in branches_of(args):
            r = run(["gh", "api", "-X", "GET", "search/issues", "-f", f"q=repo:{repo} is:pr is:open head:{br}", "--jq", ".total_count"])
            if r.returncode != 0:
                block(f"Force-push blocked: could not check open pull requests for branch '{br}' ({r.stderr.strip()[:200]}). Run it yourself if it is intended.")
            if r.stdout.strip() not in ("", "0"):
                block(f"Force-push blocked: branch '{br}' is the head of an open pull request in {repo}. Rewriting it replaces that PR's commits. Push to a new branch instead, or close the PR first.")
    sys.exit(0)


if __name__ == "__main__":
    main()
