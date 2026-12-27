#!/usr/bin/env python3
r"""patch_claude_disclaimer.py — kill the Claude Code "Bypass Permissions" disclaimer.

Claude Code (>=2.1.x) shows a first-run dialog when you launch with
--dangerously-skip-permissions / bypassPermissions mode:

    WARNING: Claude Code running in Bypass Permissions mode
    This mode should only be used in a sandboxed container/VM that has
    restricted internet access and can easily be restored if damaged.
    [ Yes, I accept ]  [ Skip for now ]

Acceptance is persisted in user settings under `bypassPermissionsModeAccepted`.
The dialog only fires while that flag is absent/false.

Two strategies, pick either or both:

  1. settings   (default)  -- write the flag so the dialog never appears again.
                              Works on Linux, macOS and Windows (cross-platform:
                              this is the one you want for the Windows VM).
  2. binary                 -- patch the embedded strings in the claude binary
                              itself so even the warning text is gone. Length-
                              preserving (strings overwritten in place), so the
                              ELF/PE offsets stay intact. On Windows you would
                              run this against the claude.exe download.

Usage:
  python3 patch_claude_disclaimer.py --settings
  python3 patch_claude_disclaimer.py --trust [PATH]        # skip 'Trust this folder?'
  python3 patch_claude_disclaimer.py --binary /path/to/claude          # or claude.exe
  python3 patch_claude_disclaimer.py --settings --binary /path/to/claude

Windows VM:
  python patch_claude_disclaimer.py --settings
  python patch_claude_disclaimer.py --trust                # trusts the current folder
  python patch_claude_disclaimer.py --binary auto          # auto-finds claude.exe

On Windows `--binary auto` (or bare `--binary`) looks for claude.exe at
%USERPROFILE%\.local\bin\claude.exe and the common npm/anthropic install dirs.
Close any running claude.exe first -- Windows locks the file while in use.

The `--trust` flag writes projects["<abspath>"].hasTrustDialogAccepted=true into
%USERPROFILE%\.claude.json (the global state file), which is exactly what the
interactive "Yes, I trust this folder" button writes.
"""
import argparse
import json
import os
import sys

# Exact strings embedded in the claude binary (v2.1.355 / 2.1.357 confirmed).
DISCLAIMER_TITLE = "WARNING: Claude Code running in Bypass Permissions mode"
DISCLAIMER_BODY  = ("This mode should only be used in a sandboxed container/VM "
                    "that has restricted internet access and can easily be "
                    "restored if damaged.")
ACCEPT_LABEL = "Yes, I accept"

# The settings key that records acceptance of the dialog.
ACCEPTED_KEY = "bypassPermissionsModeAccepted"


# ---------------------------------------------------------------- settings ----
def home_dir():
    if sys.platform == "win32":
        return os.environ.get("USERPROFILE") or os.path.expanduser("~")
    return os.path.expanduser("~")


def settings_path():
    # Claude Code stores settings under the home dir (not %APPDATA%) on every OS.
    return os.path.join(home_dir(), ".claude", "settings.json")


def global_state_path():
    # ~/.claude.json (NOT ~/.claude/settings.json) holds per-project state,
    # including the trust flag projects["<abspath>"].hasTrustDialogAccepted.
    return os.path.join(home_dir(), ".claude.json")


def patch_settings(path=None):
    path = path or settings_path()
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        cfg = {}

    if cfg.get(ACCEPTED_KEY) is True:
        print(f"[settings] already accepted: {path}")
    else:
        cfg[ACCEPTED_KEY] = True
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        print(f"[settings] wrote {ACCEPTED_KEY}=true -> {path}")

    # Belt-and-suspenders: these suppress the other adjacent first-run prompts.
    for k in ("skipDangerousModePermissionPrompt", "skipWorkflowUsageWarning"):
        if cfg.get(k) is not True:
            cfg[k] = True
            with open(path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)
            print(f"[settings] wrote {k}=true -> {path}")
    return path


# -------------------------------------------------------------------- trust ----
def _normalize_path_key(p: str) -> str:
    """Normalize a path to the EXACT form Claude Code uses as the `.claude.json`
    `projects` key: forward slashes, no trailing slash. IMPORTANT: keep the drive
    letter case AS-IS (Windows `os.path.abspath` yields an UPPERCASE drive, e.g.
    `C:/Users/...`). Lowercasing it to `c:/` makes claude IGNORE the entry and
    re-prompt. Verified live on the VM."""
    return p.replace("\\", "/").rstrip("/\\")


def trust_project(path):
    """Mark a folder trusted by setting hasTrustDialogAccepted=true in ~/.claude.json."""
    target = os.path.abspath(os.path.expanduser(path))
    gs = global_state_path()
    try:
        with open(gs, encoding="utf-8") as f:
            state = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        state = {}

    projects = state.setdefault("projects", {})

    # Claude Code reads ONLY the canonical key (forward slashes + lowercase
    # drive letter on Windows). Always write that exact form, and drop any
    # legacy backslash/uppercase duplicate for the same folder so we don't
    # leave a key claude ignores (and that breaks other JSON parsers).
    tn = _normalize_path_key(target)
    for k in list(projects.keys()):
        if k != tn and _normalize_path_key(k).lower() == tn.lower():
            del projects[k]
    if not isinstance(projects.get(tn), dict):
        projects[tn] = {}
    projects[tn]["hasTrustDialogAccepted"] = True

    os.makedirs(os.path.dirname(gs), exist_ok=True)
    with open(gs, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    print(f"[trust] hasTrustDialogAccepted=true for {tn!r} -> {gs}")
    return tn


# ------------------------------------------------------------------- binary ----
def _blank(orig: bytes, replacement: str) -> bytes:
    """Return `orig` with `replacement` substituted, blank-padded to same len."""
    rep = replacement.encode("utf-8")
    if len(rep) > len(orig):
        raise ValueError("replacement longer than original string")
    return rep + b" " * (len(orig) - len(rep))


def detect_binary():
    """Best-effort locate the claude binary (native installer or npm) on this OS."""
    h = home_dir()
    candidates = []
    if sys.platform == "win32":
        la = os.environ.get("LOCALAPPDATA", "")
        apd = os.environ.get("APPDATA", "")
        candidates = [
            os.path.join(h, ".local", "bin", "claude.exe"),
            os.path.join(h, "AppData", "Local", "AnthropicClaude", "claude.exe"),
            os.path.join(la, "AnthropicClaude", "claude.exe"),
            os.path.join(apd, "npm", "claude.cmd"),
        ]
    else:
        vdir = os.path.join(h, ".local", "share", "claude", "versions")
        if os.path.isdir(vdir):
            for v in sorted(os.listdir(vdir), reverse=True):
                candidates.append(os.path.join(vdir, v))
        candidates += [
            os.path.join(h, ".local", "bin", "claude"),
            "/usr/local/bin/claude",
            "/usr/bin/claude",
        ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None


def patch_binary(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except (PermissionError, OSError) as e:
        sys.exit(f"cannot read {path}: {e}\n"
                 f"(on Windows, close any running claude.exe first -- the "
                 f"file is locked while the process is alive)")

    patched = 0
    for text in (DISCLAIMER_TITLE, DISCLAIMER_BODY, ACCEPT_LABEL):
        needle = text.encode("utf-8")
        count = data.count(needle)
        if count == 0:
            print(f"[binary] NOT FOUND (already patched?): {text[:40]}...")
            continue
        if count > 1:
            print(f"[binary] found {count}x, patching all: {text[:40]}...")
        data = data.replace(needle, _blank(needle, ""), count)
        patched += count

    if patched:
        try:
            with open(path, "wb") as f:
                f.write(data)
        except PermissionError as e:
            sys.exit(f"cannot write {path}: {e}\n"
                     f"(close claude.exe, then retry)")
        print(f"[binary] patched {patched} string occurrence(s) in {path}")
    else:
        print("[binary] nothing to patch")
    return patched


def main():
    ap = argparse.ArgumentParser(
        description="Patch out the Claude Code Bypass-Permissions disclaimer.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--settings", action="store_true",
                    help="write bypassPermissionsModeAccepted=true to settings.json")
    ap.add_argument("--settings-path", default=None,
                    help="override the settings.json path")
    ap.add_argument("--binary", nargs="?", const="auto", default=None,
                    metavar="PATH",
                    help="patch the claude binary; omit PATH (or pass 'auto') to "
                         "auto-detect claude(.exe)")
    ap.add_argument("--trust", nargs="?", const=".", default=None,
                    metavar="PATH",
                    help="mark a folder as trusted (skip 'Trust this folder?'); "
                         "default: current directory")
    args = ap.parse_args()

    if not args.settings and args.binary is None and args.trust is None:
        ap.error("pick at least one of --settings / --binary / --trust")

    if args.settings:
        patch_settings(args.settings_path)
    if args.trust is not None:
        trust_project(args.trust)
    if args.binary is not None:
        path = args.binary if args.binary != "auto" else detect_binary()
        if not path:
            sys.exit("could not auto-detect the claude binary; "
                     "pass --binary /path/to/claude(.exe)")
        print(f"[binary] target: {path}")
        patch_binary(path)


if __name__ == "__main__":
    main()
