#!/usr/bin/env python3
"""Refresh a Claude Code OAuth access token using a refresh token.

By default reads the refresh token from ~/.claude/.credentials.json; pass
--refresh-token to supply one directly. With --write, persists the rotated
tokens back to the credentials file.
"""
import argparse
import json
import os
import sys
import urllib.request
import urllib.error

CRED_PATH = os.path.expanduser("~/.claude/.credentials.json")

# Claude Code OAuth token endpoint + public client_id — extracted from the
# installed CLI binary (~/.local/share/claude/versions/<ver>), which now uses
# platform.claude.com (older builds used console.anthropic.com). Both hosts
# accept the same grant, but platform.claude.com is the current canonical one.
TOKEN_URL = "https://platform.claude.com/v1/oauth/token"
CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"

# Cloudflare sits in front of this endpoint and 403s (error code 1010) on any
# request that looks like a script. urllib's default "Python-urllib/x.y"
# User-Agent trips that rule. Send browser-ish headers instead.
HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
}


def load_creds():
    with open(CRED_PATH) as f:
        return json.load(f)


def refresh(refresh_token):
    body = json.dumps({
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": CLIENT_ID,
    }).encode()
    req = urllib.request.Request(
        TOKEN_URL, data=body,
        headers=HEADERS,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def main():
    ap = argparse.ArgumentParser(description="Refresh Claude OAuth access token")
    ap.add_argument("--refresh-token",
                    help="refresh token to use (default: read from credentials file)")
    ap.add_argument("--write", action="store_true",
                    help="persist rotated tokens back to the credentials file")
    args = ap.parse_args()

    creds = None
    if args.refresh_token:
        rt = args.refresh_token
    else:
        creds = load_creds()
        oauth = creds.get("claudeAiOauth") or {}
        rt = oauth.get("refreshToken")
        if not rt:
            sys.exit("No claudeAiOauth.refreshToken in credentials file; pass --refresh-token")

    try:
        tok = refresh(rt)
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        retry_after = e.headers.get("Retry-After") if e.headers else None
        hint = ""
        if retry_after:
            hint = f"\nRetry-After: {retry_after}s"
        elif e.code == 429:
            hint = "\nRate limited — wait ~60s and retry."
        sys.exit(f"HTTP {e.code}: {body}{hint}")

    access = tok.get("access_token")
    new_refresh = tok.get("refresh_token")  # may be rotated
    expires_in = tok.get("expires_in")
    print(f"access_token:  {access[:10]}...{access[-4:]}" if access else "no access_token")
    if new_refresh:
        print(f"refresh_token: {new_refresh[:10]}...{new_refresh[-4:]} (rotated)")
    if expires_in:
        print(f"expires_in:    {expires_in}s")

    if args.write and access:
        if creds is None:
            creds = load_creds()
        oauth = creds.setdefault("claudeAiOauth", {})
        oauth["accessToken"] = access
        if new_refresh:
            oauth["refreshToken"] = new_refresh
        if expires_in:
            import time
            oauth["expiresAt"] = int((time.time() + expires_in) * 1000)
        fd = os.open(CRED_PATH, os.O_WRONLY | os.O_TRUNC | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(creds, f, indent=2)
        print(f"Wrote updated tokens to {CRED_PATH}")


if __name__ == "__main__":
    main()
