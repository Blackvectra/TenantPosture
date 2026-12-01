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
import glob
import os
import re
import shlex
import subprocess
import sys

UNKNOWN = object()
FORCE = re.compile(r"^(--force|--force-with-lease(=.*)?|--force-if-includes|-f|-[a-zA-Z]*f[a-zA-Z]*)$")
# The raw-text marks of a forced or deleting git push, for a push the parser did not reach. The
# deletion marks (--delete, --prune, -d, :branch) are read only inside the push's own command, up to
# the next ; & | or newline, so a later `git branch -d` beside an unforced push still runs.
BACKSTOP = re.compile(r"\bgit\b.*\bpush\b.*(\s--force|\s--mir|\s-[a-zA-Z]*f[a-zA-Z]*\b|\s\+)"
                      r"|\bgit\b[^;&|\n]*\bpush\b[^;&|\n]*(\s--del|\s--pru|\s-[a-zA-Z]*d[a-zA-Z]*\b|\s:[^\s:])", re.S)
# Git commands known without asking git. A builtin or git-<name> program runs before an alias of the
# same name, so `git <one of these>` is never an alias; any other word is checked with git itself.
COMMANDS = {"push", "status", "log", "diff", "show", "add", "commit", "fetch", "rev-parse", "ls-files",
            "ls-remote", "grep", "blame", "checkout", "switch", "branch", "config", "remote", "merge",
            "rebase", "reset", "stash", "tag", "pull", "cherry-pick", "restore", "clone", "init", "rm",
            "mv", "worktree", "submodule", "describe", "rev-list", "cat-file", "symbolic-ref",
            "update-ref", "for-each-ref", "show-ref", "reflog", "apply", "am", "format-patch", "clean",
            "gc", "revert", "bisect", "notes", "shortlog", "archive", "help", "version"}
_listed = None
# An inline -c include.path=<file> or includeIf.<cond>.path=<file> reads another configuration file,
# which can set remote.<r>.mirror, a + push refspec or an alias the hook's own lookups never see.
INCLUDE = re.compile(r"includeif\.|include\.", re.I)
# A heredoc (<<WORD, <<-WORD, but not the <<< here-string, whose word is on the same line). The hook
# reads every line as shell, so a cd in a heredoc body would move the directory it checks, though
# bash only passes the body to the command as text.
HEREDOC = re.compile(r"(?<!<)<<(?!<)")
# A git push in the raw text, counted against the pushes the parser reached to find nested ones.
RAW_PUSH = re.compile(r"\bgit\b[^;&|\n()]*?\bpush\b")
# Raw-text signs that a push the parser did not reach may run in another repository, or with
# configuration the hook's lookups do not read.
ELSEWHERE = re.compile(r"\b(cd|pushd|popd|chroot)\b|\s-C\b|--chdir|--git-dir|--work-tree|\bGIT_\w*|\bgit\b[^;&|\n]*\s(-c|--config-env)\b")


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


# git push options that take no separate value, so the next word is still a positional argument.
NOVALUE = {"--force-if-includes", "--no-force-if-includes", "--set-upstream", "--verbose", "--quiet",
           "--verify", "--no-verify", "--progress", "--no-progress", "--porcelain", "--dry-run",
           "--atomic", "--no-atomic", "--tags", "--follow-tags", "--no-follow-tags", "--thin",
           "--no-thin", "--ipv4", "--ipv6", "--all", "--branches", "--prune", "--delete", "--signed",
           "--no-signed", "--no-recurse-submodules"}


def unknown_option(a):
    """An option the hook does not know to take no separate value, so the next word may be its value."""
    return a.startswith("-") and "=" not in a and not FORCE.match(a) and a not in NOVALUE and not re.fullmatch(r"-[fuvqnd46]+", a)


# Long options git accepts by any unambiguous prefix (--mir is --mirror). An ambiguous prefix makes
# git refuse the command, so reading it as the riskier option only blocks a push git would not run.
LONG = ("--mirror", "--all", "--branches", "--force-with-lease", "--force-if-includes", "--force", "--repo",
        "--delete", "--prune")


def is_del(spec):
    """A refspec with an empty source (:branch, +:branch), which deletes the remote branch."""
    s = spec.lstrip("+")
    return s.startswith(":") and len(s) > 1


def known_command(word):
    """True when `git <word>` runs a git command rather than an alias of that name."""
    global _listed
    if word in COMMANDS:
        return True
    if _listed is None:
        r = run(["git", "--list-cmds=builtins,main,others"])
        if r.returncode != 0:
            block(f"Force-push check blocked: git could not list its commands ({r.stderr.strip()[:200]}), so whether 'git {word}' is an alias that pushes could not be checked. Run it yourself if it is intended.")
        _listed = set(r.stdout.split())
    return word in _listed


def expand_alias(sub, inline, config_moved, cwd):
    """The words git runs in place of `git <sub>` when <sub> is an alias, else None."""
    # An alias defined inline, by an earlier git config in the command, or in a repository the hook
    # cannot resolve is not what `git config` reads here, so its expansion is unknown.
    # An inline include.path / includeIf.* reads another file, which may define the alias.
    if any(INCLUDE.match(c) or c.lower().startswith("alias.") for c in inline) or config_moved or cwd is UNKNOWN:
        block(f"Force-push check blocked: 'git {sub}' may be an alias, and an inline -c (an alias or an include of another config file), an earlier git config or an unresolved repository means its definition could not be read. Run it yourself if it is intended.")
    r = run(["git", "config", "--get", f"alias.{sub}"], cwd)
    if r.returncode == 1:
        # Not an alias. With help.autocorrect on, git may run the command it guesses was meant (psuh is push).
        ac = run(["git", "config", "--get", "help.autocorrect"], cwd)
        if ac.returncode not in (0, 1):
            block(f"Force-push check blocked: the git configuration could not be read ({ac.stderr.strip()[:200]}), so whether 'git {sub}' is an alias that pushes could not be checked. Run it yourself if it is intended.")
        mode = ac.stdout.strip().lower()
        if ac.returncode == 0 and mode not in ("0", "never", "show", "false", "no", "off"):
            block(f"Force-push check blocked: 'git {sub}' is not a git command or alias, and help.autocorrect={mode} may run the command git guesses was meant, which could be a push. Correct the command, or run it yourself.")
        return None
    if r.returncode != 0:
        block(f"Force-push check blocked: the git configuration could not be read ({r.stderr.strip()[:200]}), so whether 'git {sub}' is an alias that pushes could not be checked. Run it yourself if it is intended.")
    val = r.stdout.strip()
    if val.startswith("!"):
        # A shell alias runs its text in a shell, which the hook does not follow. It may run only git
        # commands the hook knows, and no push.
        called = [re.sub(r"[;&|)'\"]+$", "", w) for w in re.findall(r"\bgit\b(?:\s+-\S+)*\s+(\S+)", val[1:])]
        if re.search(r"\bpush\b", val) or not all(known_command(w) for w in called):
            block(f"Force-push check blocked: 'git {sub}' is a shell alias that may run a git push, which the hook cannot follow into a shell. Run the git command directly, or run it yourself.")
        return None
    try:
        return shlex.split(val)
    except ValueError:
        block(f"Force-push check blocked: the alias 'git {sub}' could not be parsed, so whether it pushes could not be checked. Run it yourself if it is intended.")


def canon(a):
    """The full name of an abbreviated long option, keeping any =value."""
    name, eq, val = a.partition("=")
    if not a.startswith("--") or len(name) < 3 or name in NOVALUE or name in LONG:
        return a
    for full in LONG:
        if full.startswith(name):
            return full + eq + val
    return a


def git_config(key, cwd):
    return run(["git", "config", "--get-all", key], cwd).stdout.split()


def implicit_branch(remote, cwd):
    """The branch a `git push` with no refspec writes to, per push.default and the remote's config."""
    cur = current_branch(cwd)
    if git_config(f"remote.{remote}.push", cwd):
        block(f"Force-push blocked: remote '{remote}' has configured push refspecs, so the destination branch could not be resolved. Name the branch, or run it yourself.")
    mode = (git_config("push.default", cwd) or ["simple"])[-1]
    if mode in ("upstream", "tracking"):
        merge = git_config(f"branch.{cur}.merge", cwd)
        if not merge:
            block(f"Force-push blocked: push.default={mode} but branch '{cur}' has no upstream, so the destination could not be resolved. Name the branch, or run it yourself.")
        return re.sub(r"^refs/heads/", "", merge[-1])
    if mode in ("simple", "current"):
        return cur
    block(f"Force-push blocked: push.default={mode} may push several branches, and each one's pull requests are not checked. Name the branch, or run it yourself.")


def default_remote(cwd):
    """The remote a `git push` with no repository argument writes to, in Git's own order."""
    cur = current_branch(cwd)
    for key in (f"branch.{cur}.pushRemote", "remote.pushDefault", f"branch.{cur}.remote"):
        val = git_config(key, cwd)
        if val:
            # Single-valued keys: git uses the last (most local) value, as `git config --get` does.
            return val[-1]
    # With no setting, git uses the only configured remote when there is exactly one, else origin.
    names = run(["git", "remote"], cwd).stdout.split()
    return names[0] if len(names) == 1 else "origin"


def branches_of(refspecs, remote, cwd):
    """Remote branch names the refspecs of a `git push` write to."""
    if not refspecs:
        return [implicit_branch(remote, cwd)]
    out = []
    for spec in refspecs:
        # A refspec without ':' goes where remote.<r>.push maps its source, which may be another branch.
        if ":" not in spec and git_config(f"remote.{remote}.push", cwd):
            block(f"Force-push blocked: remote '{remote}' has configured push refspecs that can map '{spec}' to another branch, so the destination could not be resolved. Write the refspec as src:dst, or run it yourself.")
        dst = spec.lstrip("+").split(":")[-1]
        # Only a source-only refspec (HEAD, +@) goes to the current branch. In src:HEAD the
        # destination is a remote branch literally named HEAD (refs/heads/HEAD), so it is checked as written.
        if ":" not in spec and dst in ("HEAD", "@"):
            dst = current_branch(cwd)
        dst = re.sub(r"^refs/heads/", "", dst)
        # heads/x is branch x when that exists (git tries refs/<name> first), else a branch named
        # heads/x, so both are checked.
        if dst.startswith("heads/"):
            out.append(dst[len("heads/"):])
        if "*" in dst:
            # refs/heads/*:refs/heads/* pushes every branch that matches the pattern.
            block(f"Force-push blocked: the refspec '{spec}' is a pattern that can push many branches, and each one's pull requests are not checked. Name the branches, or run it yourself.")
        if not dst:
            # `:` and `+:` push every matching branch, like --all.
            block("Force-push blocked: the refspec ':' pushes every matching branch, and each one's pull requests are not checked. Name the branches, or run it yourself.")
        out.append(dst)
    return out


def configured_forcing(cwd):
    """A description of any remote configured to force a plain push (a mirror or a + push refspec), else None."""
    m = run(["git", "config", "--type=bool", "--get-regexp", r"^remote\..*\.mirror$"], cwd)
    p = run(["git", "config", "--get-regexp", r"^remote\..*\.push$"], cwd)
    if m.returncode not in (0, 1) or p.returncode not in (0, 1):
        return "the git configuration could not be read"
    for line in m.stdout.splitlines():
        key, _, val = line.partition(" ")
        if val.strip() == "true":
            return f"{key} is set"
    for line in p.stdout.splitlines():
        key, _, val = line.partition(" ")
        if val.strip().startswith("+"):
            return f"{key} is a forced refspec"
    return None


def check_unparsed(cmd, dirs, moved):
    """Block a git push the parser did not reach (inside bash -c, eval or a quoted string) that may
    be forced by configuration rather than a flag, which the raw-text backstop cannot see."""
    if moved or ELSEWHERE.search(cmd):
        reason = "the command may change the repository or configuration it uses (a cd, -C, -c, GIT_* or an earlier git config)"
    else:
        reason = next((r for r in (configured_forcing(d) for d in dirs) if r), None)
    if reason:
        block(f"Force-push check blocked: the command holds a git push the hook could not parse (inside bash -c, eval or a quoted string), and {reason}, so it may force-push without a force flag. Run the push as its own command, or run it yourself.")


def main():
    try:
        cmd = json.load(sys.stdin).get("tool_input", {}).get("command", "")
    except (ValueError, AttributeError):
        sys.exit(0)
    # Split on every shell control operator (&&, ||, ;, |, &, parentheses, newlines), so a
    # push inside a subshell, pipeline or background job is still seen.
    try:
        # Bash deletes a backslash-newline outright (even inside a word), so remove it before newlines become separators.
        # A word of digits right before < or > is the redirection's descriptor (2>/dev/null), which
        # shlex would split off as an argument, so drop it; `2 > x` keeps 2 as an argument.
        lex = shlex.shlex(re.sub(r"(^|(?<=[\s;&|()]))\d+(?=[<>])", "", re.sub(r"\\\r?\n", "", cmd)).replace("\n", " ; "), posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        # No comment handling: shlex would cut `feature#fix` at the '#', which bash keeps as one
        # word. Reading a real comment as a command can only block, never allow.
        lex.commenters = ""
        tokens = list(lex)
    except ValueError:
        # Unbalanced quotes are common in heredocs; block only when a forced git push could be in it.
        if BACKSTOP.search(cmd):
            block("Force-push check blocked: the command could not be parsed (unbalanced quotes?), so a forced or deleting git push in it could not be ruled out. Run it yourself if it is intended.")
        # An unflagged push can still be forced by a configured mirror or + refspec.
        if RAW_PUSH.search(cmd):
            check_unparsed(cmd, [None], False)
        sys.exit(0)
    # Each part keeps the subshell depth it runs at: a cd inside ( ... ) ends with the subshell.
    # A part next to | or a single & runs in its own subprocess, so a cd there does not carry over,
    # and a part after && or || (or before ||) may not run at all, so a cd there is unresolved too.
    parts, cur, depth, skip, last = [], [], 0, False, ""
    piped = lambda t: t in ("|", "&", "|&")
    cond = lambda t, nxt: piped(t) or piped(nxt) or t in ("&&", "||") or nxt == "||"
    for t in tokens:
        if skip:
            skip = False
            continue
        # A redirection (>, 2>&1, <) does not end the command: drop it and its target word,
        # including the descriptor after >& or <& (the 1 in 2>&1).
        if t and set(t) <= set("<>&") and ("<" in t or ">" in t):
            skip = True
            continue
        if t and all(c in "();<>|&" for c in t):
            parts.append((cur, depth, cond(last, t)))
            cur, last = [], t
            depth += t.count("(") - t.count(")")
        else:
            cur.append(t)
    parts.append((cur, depth, cond(last, "")))
    # A `cd` earlier in the command moves where a later git runs. None means the hook's own
    # directory; UNKNOWN means a cd the hook could not follow (cd -, a variable, pushd/popd).
    shell_dir, saved, prev = None, [], 0
    # A git switch or checkout earlier in the command changes which branch HEAD names when the push runs.
    head_moved = False
    config_moved = False
    env_moved = False
    analyzed, pushes, literal = False, 0, 0
    heredoc = bool(HEREDOC.search(cmd))
    for argv, d, sub in parts:
        while d > prev:
            saved.append(shell_dir)
            prev += 1
        while d < prev:
            shell_dir = saved.pop() if saved else UNKNOWN
            prev -= 1
        # Shell keywords (then, do, else, {, !, ...) start a segment inside a compound command; a cd
        # there runs only on some paths, so it leaves the directory unresolved like a conditional cd.
        kw = False
        while argv and argv[0] in ("if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "case", "esac", "{", "}", "!", "time", "select", "function"):
            argv.pop(0)
            kw = True
        if argv and argv[0] in ("cd", "pushd", "popd"):
            target = argv[1] if len(argv) > 1 else "~"
            if sub or kw or argv[0] == "popd" or target == "-" or "$" in target or "`" in target or shell_dir is UNKNOWN:
                shell_dir = UNKNOWN
            else:
                shell_dir = os.path.join(shell_dir or os.getcwd(), os.path.expanduser(target))
            continue
        # /usr/bin/git and git.exe are git too. A GIT_* assignment before it (GIT_DIR=..., GIT_CONFIG_*)
        # picks another repository or configuration, which the hook's own lookups would not see.
        # A GIT_* name anywhere outside a git command (export GIT_DIR=..., declare -x, unset) may change
        # the repository every later git command uses, so it stays unresolved for the rest of the command.
        # env -C / --chdir, sudo -D / --chdir / -R / --chroot and chroot run git in another directory
        # or root, so the repository there is not the one the hook's lookups read.
        env_git, chdir, seen = False, False, set()
        while argv and re.sub(r"\.exe$", "", os.path.basename(argv[0]), flags=re.I) != "git":
            w, base = argv[0], os.path.basename(argv[0])
            env_git = env_git or bool(re.search(r"\bGIT_\w*", w))
            if base == "chroot" or ("env" in seen and re.match(r"^(-[^-]*C|--c)", w)) or ("sudo" in seen and re.match(r"^(-[^-]*[DR]|--ch)", w)):
                chdir = True
            seen.add(base)
            argv.pop(0)
        if env_git and len(argv) < 2:
            env_moved = True
        env_git = env_git or env_moved
        if len(argv) < 2:
            continue
        # skip `git -c k=v ...` options to find the subcommand, expanding an alias into the words it
        # stands for (git fp, with alias.fp=push --force, is a forced push)
        i, cwd, inline, hops = 1, (UNKNOWN if (env_git or chdir) else shell_dir), [], 0
        while True:
            while i < len(argv) and argv[i].startswith("-"):
                if argv[i] in ("-c", "--config-env") and i + 1 < len(argv):
                    inline.append(argv[i + 1])
                # --config-env=<name>=<envvar> overrides configuration the way -c does.
                if argv[i].startswith("--config-env="):
                    inline.append(argv[i].split("=", 1)[1])
                # --git-dir and --work-tree pick another repository, which the lookups would not see.
                if argv[i].startswith(("--git-dir", "--work-tree")):
                    cwd = UNKNOWN
                if argv[i] == "-C" and i + 1 < len(argv):
                    cwd = UNKNOWN if cwd is UNKNOWN else os.path.join(cwd or os.getcwd(), argv[i + 1])
                i += 2 if argv[i] in ("-c", "-C", "--config-env") else 1
            if i >= len(argv) or known_command(argv[i]):
                break
            exp = expand_alias(argv[i], inline, config_moved, cwd)
            if not exp:
                break
            hops += 1
            if hops > 10:
                block(f"Force-push check blocked: the alias 'git {argv[i]}' expands through more than 10 aliases (a loop?), so whether it pushes could not be checked. Run it yourself if it is intended.")
            argv = argv[:i] + exp + argv[i + 1:]
        # Any earlier git command except a few known not to move HEAD (switch, checkout, branch -m,
        # symbolic-ref, rebase...) may change which branch HEAD names when the push runs.
        if i < len(argv) and argv[i] not in ("push", "status", "log", "diff", "show", "add", "commit", "fetch", "rev-parse", "ls-files", "ls-remote", "grep", "blame"):
            head_moved = True
        # git remote set-url / rename and git config can change where a later push goes, which the
        # hook's own lookups (run before the command) would not see.
        if i < len(argv) and argv[i] in ("remote", "config"):
            config_moved = True
        if i >= len(argv) or argv[i] != "push":
            continue
        args = [canon(a) for a in argv[i + 1:]]
        # Checked before the unforced shortcut: a pending config change can make a plain push forced
        # (remote.<r>.mirror), which the hook's lookups, run before the command, would not see.
        if config_moved:
            block("Force-push blocked: an earlier git remote or git config in the command may change where or how this push goes, so it could not be checked. Run them separately, or run it yourself.")
        pushes += 1
        # A push reached through an alias has no `git … push` in the raw text, so it is not counted
        # against the raw pushes: it must not hide a nested one beside it.
        literal += hops == 0
        # Bash brace expansion ({a,b} or {1..3}) turns one word into several refspecs or remotes, which
        # the hook would read as one literal name. git's own @{...} has no comma or .., so it stays allowed.
        if any(re.search(r"\{[^{}]*(,|\.\.)[^{}]*\}", a) for a in args):
            block("Force-push blocked: an argument holds a shell brace expansion, so the destination could not be resolved. Write each remote and branch out, or run it yourself.")
        # Bash pathname expansion (? and [...]) can turn a word into a file name that is also a branch.
        # * is also a refspec wildcard, so it blocks only when it matches a file where the push runs.
        for a in args:
            if "?" in a or "[" in a or ("*" in a and (cwd is UNKNOWN or glob.glob(os.path.join(glob.escape(cwd or os.getcwd()), a)))):
                block(f"Force-push blocked: the argument {a!r} may be expanded by the shell into file names, so the destination could not be resolved. Write the branch out, or run it yourself.")
        # push -u / --set-upstream changes branch.<b>.merge, which a later push in the command may follow.
        if any(a == "--set-upstream" or (re.match(r"^-[a-zA-Z]+$", a) and "u" in a) for a in args):
            config_moved = True
        # --mirror force-updates every ref without a force flag, so it counts as forced.
        if "--mirror" in args:
            block("Force-push blocked: --mirror force-updates every branch, and each one's pull requests are not checked. Push the branches one at a time, or run it yourself.")
        # --prune deletes remote branches the command never names, so they cannot be checked one by one.
        if "--prune" in args:
            block("Branch deletion blocked: git push --prune deletes every remote branch with no local counterpart, and each one's pull requests are not checked. Push without --prune, or run it yourself.")
        # `git -c remote.x.pushurl=...` (or .mirror, .push) changes where and how the push goes, and
        # can force it with no force flag, but the hook's own git lookups read the stored configuration.
        if any(re.match(r"(remote|branch|push|url)\.", c, re.I) for c in inline):
            block("Force-push blocked: an inline -c option changes remote, branch or push configuration, so the destination could not be resolved. Run it yourself if it is intended.")
        # include.path / includeIf.*.path reads a file the hook does not, which can set a mirror or a
        # + refspec that forces this push with no force flag. Checked before the unforced shortcut.
        if any(INCLUDE.match(c) for c in inline):
            block("Force-push blocked: an inline -c include.path or includeIf option reads another configuration file, which can make this push forced (a mirror or a + refspec) without a force flag. Run it yourself if it is intended.")
        # The hook does not expand shell variables or substitutions: `$branch` is not a branch name.
        # Checked before the unforced shortcut, since "$remote" may name a mirror remote whose
        # configured forcing the lookup below would miss under its literal name.
        if any("$" in a or "`" in a for a in args):
            block("Force-push blocked: an argument holds a shell expansion, so the destination could not be resolved. Write the remote and branch out, or run it yourself.")
        # --delete, -d and a refspec with an empty source (:branch) delete the remote branch. GitHub
        # closes an open pull request whose head branch is deleted, so a deletion is checked the way a
        # forced push is.
        delete_all = "--delete" in args or any(re.match(r"^-[a-zA-Z]+$", a) and "d" in a for a in args)
        deleting = delete_all or any(is_del(a) for a in args if not a.startswith("-"))
        forced = deleting or any(FORCE.match(a) or a.startswith("+") for a in args)
        if not forced:
            # A configured `remote.<r>.push` with a + refspec, or remote.<r>.mirror, makes a plain
            # push forced. Refspecs on the command line replace the configured ones.
            rest = [a for a in args if not a.startswith("-")]
            # An option that may take the next word as its value (--recurse-submodules no) makes the
            # positional count unreliable, so configured forcing is still checked below.
            if len(rest) > 1 and not any(unknown_option(a) for a in args):
                continue
        # Every check from here reads the repository the push runs in. The hook reads each heredoc
        # body line as a command, so a cd in a body would move that repository though bash never
        # runs it. A push that names its remote and branch and is unforced passed above, unaffected.
        if heredoc:
            block("Force-push check blocked: the command holds a heredoc (<<), whose body the hook cannot tell from commands, and this push's check depends on the directory it runs in. Run the push as its own command, or run it yourself.")
        if not forced:
            repo = [a for a in args if a.startswith("--repo")]
            if repo and not all(a.startswith("--repo=") for a in repo):
                block("Force-push blocked: --repo with a separate value names the destination outside the arguments the hook reads, so a configured mirror or forced refspec could not be checked. Use --repo=<remote>, or run it yourself.")
            # An unresolved repository (unfollowed cd, GIT_DIR=...) may configure a mirror or forced
            # refspec the hook cannot read, which forces this push without a flag.
            if cwd is UNKNOWN:
                block("Force-push blocked: the repository being pushed could not be resolved (an unfollowed cd, env -C, sudo -D, --git-dir or a GIT_* variable), so a configured mirror or forced refspec could not be checked. Run it yourself if it is intended.")
            r = repo[-1].partition("=")[2] if repo else (rest[0] if rest else default_remote(cwd))
            # A mirror remote pushes every ref, so one branch check cannot cover it.
            # Read as a boolean, so 1, yes and on count as true the way git counts them.
            if "true" in run(["git", "config", "--type=bool", "--get-all", f"remote.{r}.mirror"], cwd).stdout.split():
                block(f"Force-push blocked: remote '{r}' is configured as a mirror, so this push force-updates every branch. Push the branches one at a time, or run it yourself.")
            if not any(v.startswith("+") for v in git_config(f"remote.{r}.push", cwd)):
                continue
        analyzed = True
        # A word starting with # begins a shell comment, which drops the words after it. The hook
        # keeps # inside a branch name, so a comment here cannot be told apart and blocks.
        if any(a.startswith("#") for a in args):
            block("Force-push blocked: an argument starts with '#', which may be a shell comment, so the destination could not be resolved. Remove the comment, or run it yourself.")
        # An option that takes its value as the next word (--recurse-submodules no, -o x) would make
        # that value look like a refspec. Only options known to take no separate value are read.
        for a in args:
            if unknown_option(a):
                block(f"Force-push blocked: the option '{a}' is not one the hook knows, and it may take the next word as its value, so the destination could not be resolved. Use --option=value, or run it yourself.")
        # --repo names the destination outside the positional arguments the hook reads.
        if any(a.startswith("--repo") for a in args):
            block("Force-push blocked: --repo sets the destination, which the hook does not resolve. Name the remote as an argument, or run it yourself.")
        if cwd is UNKNOWN:
            block("Force-push blocked: the repository being pushed could not be resolved (an unfollowed cd, env -C, sudo -D, --git-dir or a GIT_* variable). Run it yourself if it is intended.")
        if any(a in ("--all", "--branches") for a in args):
            block("Force-push blocked: --all rewrites every branch, and each one's pull requests are not checked. Push the branches one at a time, or run it yourself.")
        rest = [a for a in args if not a.startswith("-")]
        # With --delete, each plain name is a branch to delete, the way :name is.
        specs = [(":" + s.lstrip("+")) if delete_all and ":" not in s else s for s in rest[1:]]
        # The pushed branch and the default remote follow HEAD, which an earlier switch or checkout
        # moves. A deletion names its branch, so it does not depend on HEAD.
        if head_moved and (len(rest) < 2 or any(s.lstrip("+").split(":")[0] in ("", "HEAD", "@") for s in specs if not is_del(s))):
            block("Force-push blocked: an earlier git command (switch, checkout, branch -m...) may change the current branch, so the branch this push updates could not be resolved. Name the branch, or run it yourself.")
        remote = rest[0] if rest else default_remote(cwd)
        # A URL can be rewritten by url.<base>.insteadOf or pushInsteadOf, so its real destination may differ.
        if re.search(r"[:/]", remote):
            rw = run(["git", "config", "--get-regexp", r"^url\..*\.(push)?insteadof$"], cwd)
            if rw.returncode not in (0, 1):
                block("Force-push blocked: could not read the URL rewrite configuration, so the destination could not be resolved. Run it yourself if it is intended.")
            for line in rw.stdout.splitlines():
                val = line.partition(" ")[2]
                if val and remote.startswith(val):
                    block(f"Force-push blocked: the URL {remote!r} is rewritten by url.*.insteadOf configuration, so the destination could not be resolved. Name the remote, or run it yourself.")
        # The remote may be a name (resolved in the command's own directory) or a URL. A push
        # goes to the push URLs (remote.<name>.pushurl when set), which can differ from the fetch URL.
        urls = [remote] if re.search(r"[:/]", remote) else run(["git", "remote", "get-url", "--push", "--all", remote], cwd).stdout.split()
        if not urls:
            block(f"Force-push blocked: could not read the push URL of remote '{remote}', so open pull requests could not be checked. Run it yourself if it is intended.")
        repos, pushed = [], set()
        for url in urls:
            m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(\.git)?/?$", url)
            if not m:
                block(f"Force-push blocked: could not tell which GitHub repository remote '{remote}' is ({url!r}), so open pull requests could not be checked. Run it yourself if it is intended.")
            repo = m.group(1)
            pushed.add(repo.lower())
            # A fork's branch usually heads a PR in the parent repository, not in the fork.
            p = run(["gh", "api", "--hostname", "github.com", f"repos/{repo}", "--jq", ".parent.full_name // empty"])
            if p.returncode != 0:
                block(f"Force-push blocked: could not read repository {repo} ({p.stderr.strip()[:200]}), so open pull requests could not be checked. Run it yourself if it is intended.")
            repos += [x for x in [repo] + p.stdout.split() if x not in repos]
        # Each destination branch, and whether the push deletes it rather than rewriting it.
        if specs:
            targets = [(b, is_del(s)) for s in specs for b in branches_of([s], remote, cwd)]
        else:
            targets = [(b, delete_all) for b in branches_of([], remote, cwd)]
        for br, dele in targets:
            for rp in repos:
                # head: in search is a prefix match (head:change also finds change-docs), so each
                # hit's real head branch is read and compared exactly, on every page. A PR in the
                # parent may come from another fork, so its head repository must be one pushed to.
                r = run(["gh", "api", "--hostname", "github.com", "--paginate", "-X", "GET", "search/issues", "-f", f"q=repo:{rp} is:pr is:open head:{br}", "-f", "per_page=100", "--jq", ".items[].number"])
                if r.returncode != 0:
                    block(f"Force-push blocked: could not check open pull requests for branch '{br}' ({r.stderr.strip()[:200]}). Run it yourself if it is intended.")
                for num in r.stdout.split():
                    h = run(["gh", "api", "--hostname", "github.com", f"repos/{rp}/pulls/{num}", "--jq", '(.head.repo.full_name // "") + " " + .head.ref'])
                    if h.returncode != 0:
                        block(f"Force-push blocked: could not read pull request {num} in {rp} ({h.stderr.strip()[:200]}). Run it yourself if it is intended.")
                    head_repo, _, head_ref = h.stdout.rstrip("\n").partition(" ")
                    # A deleted head fork reads as "": unknown, so it blocks.
                    if head_ref == br and (not head_repo or head_repo.lower() in pushed):
                        if dele:
                            block(f"Branch deletion blocked: branch '{br}' is the head of an open pull request in {rp}. Deleting it closes that PR. Delete it after the PR is merged or closed, or run it yourself.")
                        block(f"Force-push blocked: branch '{br}' is the head of an open pull request in {rp}. Rewriting it replaces that PR's commits. Push to a new branch instead, or close the PR first.")
    # Backstop: a forced push the parser did not reach (behind a redirection, inside bash -c or
    # eval) still shows its marker in the raw text, so it blocks rather than passing unread.
    # The raw count also catches a nested push beside one the parser did analyze.
    raw = len(RAW_PUSH.findall(cmd))
    if (not analyzed or raw > literal) and BACKSTOP.search(cmd):
        block("Force-push check blocked: the command looks like a forced or deleting git push the hook could not parse reliably (a redirection, bash -c or eval?). Run it yourself if it is intended.")
    # A nested push with no force mark (bash -c 'git push origin') is still forced by a configured
    # mirror or + refspec, so the repositories it may run in are checked for one.
    if raw > literal:
        check_unparsed(cmd, [None] + ([shell_dir] if shell_dir not in (None, UNKNOWN) else []), config_moved or env_moved or shell_dir is UNKNOWN)
    sys.exit(0)


if __name__ == "__main__":
    main()
