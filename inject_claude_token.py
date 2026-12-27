#!/usr/bin/env python3
"""Inject harvested Claude Code OAuth tokens into the credentials file.

Feeds a new `claude` process its auth by writing/merging the `claudeAiOauth`
block into Claude Code's credentials file, which is read at startup:

  Windows : %USERPROFILE%\\.claude\\.credentials.json
  POSIX   : ~/.claude/.credentials.json

Sources (highest wins for each field):
  --access-token / --refresh-token          explicit strings
  --json tokens.json                        a jwtscan --json dump (picks the
                                            anthropic_access / anthropic_refresh
                                            opaque records automatically)

Test without touching the real file: --output /tmp/creds.json
(or set CLAUDE_CRED_PATH).
"""
import argparse, json, os, sys, time


def default_path():
    if os.name == 'nt':
        base = os.environ.get('USERPROFILE') or 'C:/Users/Default'
    else:
        base = os.path.expanduser('~')
    return os.path.join(base, '.claude', '.credentials.json')


def load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except (json.JSONDecodeError, OSError) as e:
        sys.exit(f'cannot read {path}: {e}')


def pick_from_dump(dump):
    """Return (access, refresh) from a jwtscan --json dump."""
    opaque = dump.get('opaque', []) if isinstance(dump, dict) else []
    access = refresh = None
    for r in opaque:
        t, tok = r.get('type'), r.get('token', '')
        if t == 'anthropic_access' and access is None:
            access = tok
        elif t == 'anthropic_refresh' and refresh is None:
            refresh = tok
    return access, refresh


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--json', help='jwtscan --json output file')
    ap.add_argument('--access-token', help='sk-ant-oat01-... access token')
    ap.add_argument('--refresh-token', help='sk-ant-ort01-... refresh token')
    ap.add_argument('--expires-in', type=int, default=0,
                    help='access token TTL seconds (0 = leave unknown; 28800 is the typical 8h TTL)')
    ap.add_argument('--account-uuid')
    ap.add_argument('--organization-uuid')
    ap.add_argument('--scopes', help='comma-separated (default: user:inference,user:profile)')
    ap.add_argument('--subscription-type', default='max')
    ap.add_argument('--output', help='override credentials path (for testing)')
    args = ap.parse_args()

    access, refresh = args.access_token, args.refresh_token
    if args.json:
        a2, r2 = pick_from_dump(load_json(args.json))
        access = access or a2
        refresh = refresh or r2

    if not access:
        sys.exit('no access token: pass --access-token or --json with an '
                 'anthropic_access record')

    path = args.output or os.environ.get('CLAUDE_CRED_PATH') or default_path()
    creds = load_json(path)
    oauth = creds.setdefault('claudeAiOauth', {})

    oauth['accessToken'] = access
    if refresh:
        oauth['refreshToken'] = refresh
    if args.expires_in:
        oauth['expiresAt'] = int((time.time() + args.expires_in) * 1000)
    else:
        oauth.setdefault('expiresAt', 0)
    if args.account_uuid:
        oauth['accountUuid'] = args.account_uuid
    if args.organization_uuid:
        oauth['organizationUuid'] = args.organization_uuid
    if args.scopes:
        oauth['scopes'] = [s.strip() for s in args.scopes.split(',') if s.strip()]
    oauth.setdefault('scopes', ['user:inference', 'user:profile'])
    oauth.setdefault('subscriptionType', args.subscription_type)

    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.name == 'nt':
        with open(path, 'w') as f:
            json.dump(creds, f, indent=2)
    else:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(creds, f, indent=2)

    print(f'wrote claudeAiOauth -> {path}')
    print(f'  access_token  : {access[:16]}...{access[-6:]}')
    if refresh:
        print(f'  refresh_token : {refresh[:16]}...{refresh[-6:]}')
    print(f'  expiresAt     : {oauth["expiresAt"]}')
    print()
    print('WARNING: injecting the SAME refresh token on >1 machine means the first')
    print('machine to refresh ROTATES it and invalidates the others. To fan out to')
    print('many machines, inject the access token only (omit --refresh-token).')


if __name__ == '__main__':
    main()
