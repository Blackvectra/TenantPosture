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
import os
import re
import shlex
import subprocess
import sys

FORCE = re.compile(r"^(--force|--force-with-lease(=.*)?|--force-if-includes|-f|-[a-zA-Z]*f[a-zA-Z]*)$")


def lookup_timeout():
    # Seconds before a git or gh call counts as hung. TP_HOOK_TIMEOUT exists so the test suite
    # can exercise a hang quickly; a timeout always blocks, so any value fails closed.
    try:
        t = float(os.environ.get("TP_HOOK_TIMEOUT", ""))
    except ValueError:
        return 30
    return t if t > 0 else 30


def block(msg):
    sys.stderr.write(msg + "\n")
    sys.exit(2)


def run(args, cwd=None):
    # A missing tool or a hung lookup must block, not crash: a crash exits 1, which does not block.
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=lookup_timeout(), cwd=cwd)
    except (OSError, subprocess.SubprocessError) as e:
        block(f"Force-push blocked: '{args[0]}' could not run ({e}), so open pull requests could not be checked. Run it yourself if it is intended.")


def current_branch(cwd):
    cur = run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd).stdout.strip()
    if not cur or cur == "HEAD":
        block("Force-push blocked: HEAD is detached, so the destination branch could not be resolved. Run it yourself if it is intended.")
    return cur


def branches_of(refspecs, cwd):
    """Remote branch names the refspecs of a `git push` write to."""
    if not refspecs:
        return [current_branch(cwd)]
    out = []
    for spec in refspecs:
        dst = spec.lstrip("+").split(":")[-1]
        if dst in ("HEAD", "@"):
            dst = current_branch(cwd)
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
        i, cwd = 1, None
        while i < len(argv) and argv[i].startswith("-"):
            if argv[i] == "-C" and i + 1 < len(argv):
                cwd = argv[i + 1]
            i += 2 if argv[i] in ("-c", "-C") else 1
        if i >= len(argv) or argv[i] != "push":
            continue
        args = argv[i + 1:]
        forced = any(FORCE.match(a) or a.startswith("+") for a in args)
        if not forced:
            continue
        if any(a in ("--all", "--mirror", "--branches") for a in args):
            block("Force-push blocked: --all/--mirror rewrites every branch, and each one's pull requests are not checked. Push the branches one at a time, or run it yourself.")
        rest = [a for a in args if not a.startswith("-")]
        remote = rest[0] if rest else "origin"
        # The remote may be a name (resolved in the command's own directory) or a URL.
        url = remote if re.search(r"[:/]", remote) else run(["git", "remote", "get-url", remote], cwd).stdout.strip()
        m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(\.git)?/?$", url)
        if not m:
            block(f"Force-push blocked: could not tell which GitHub repository remote '{remote}' is ({url!r}), so open pull requests could not be checked. Run it yourself if it is intended.")
        repo = m.group(1)
        for br in branches_of(rest[1:], cwd):
            r = run(["gh", "api", "-X", "GET", "search/issues", "-f", f"q=repo:{repo} is:pr is:open head:{br}", "--jq", ".total_count"])
            if r.returncode != 0:
                block(f"Force-push blocked: could not check open pull requests for branch '{br}' ({r.stderr.strip()[:200]}). Run it yourself if it is intended.")
            if r.stdout.strip() not in ("", "0"):
                block(f"Force-push blocked: branch '{br}' is the head of an open pull request in {repo}. Rewriting it replaces that PR's commits. Push to a new branch instead, or close the PR first.")
    sys.exit(0)


if __name__ == "__main__":
    main()
