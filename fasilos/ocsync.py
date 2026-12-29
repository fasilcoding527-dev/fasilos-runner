# FasilOS shared sync module (Phase 2, 8.4.0). Stdlib only. Source of src/p40run.js (build-runner.mjs): edit THIS file, then run `node build-runner.mjs`.
# Derived from vm-template/agent/ocagent.py (same file formats, same conflict rule name.conflict-<stamp>.ext, same mass-delete safety).
# What it does: keeps ONE folder (workspace/ of the private GPR repo) and the OpenCode 2 chats (workspace/.oc-history/<id>.json) in sync with GPR through git.
# It never talks to the Worker and never prints a secret. The GPR token comes in through the environment and reaches git one command at a time (never on disk).
# Environment: GPR_REPO + GPR_TOKEN (or OCA_GPR_URL for tests), GPR_BRANCH, OCA_STATE (state dir), OCA_WS (the folder), OCA_BIN (opencode binary), OCA_PORT, OPENCODE_PASSWORD (for the CLI).
# H1 facts used (VERIFIED against @opencode/cli 2.6.7 on 2026-12-28, docs/OC2-FACTS.md): `opencode --server URL session list --format json | export ID | import FILE | delete ID`;
#   the list depends on the folder the CLI runs in (so the CLI always runs in the workspace folder); import refuses an id that exists (so replace = delete + import);
#   a server with OPENCODE_SERVER_PASSWORD needs OPENCODE_PASSWORD in the client.
import re, hashlib, tempfile, stat
import subprocess, os, sys, json, time, shutil, http.client, base64, glob
HOME = os.path.expanduser('~'); STATE = os.environ.get('OCA_STATE') or (HOME + '/.fasilos-state')
os.makedirs(STATE, exist_ok=True)
try: os.chmod(STATE, 0o700)
except OSError: pass
OCPORT = int(os.environ.get('OCA_PORT', '4096')); OCBIN = os.environ.get('OCA_BIN') or 'opencode'
DATA = os.environ.get('XDG_DATA_HOME') or (HOME + '/.local/share')
OCBUSY = [False]; IMPORTED = {}
def log(*a):
    # OCA_QUIET=1 (the Actions runner, whose log is PUBLIC): chat ids and file names go to a private file in the state dir, never to the log
    line = ' '.join(str(x) for x in (time.strftime('%H:%M:%S'),) + a)
    if os.environ.get('OCA_QUIET') == '1':
        try:
            with open(STATE + '/sync.log', 'a') as f: f.write(line + '\n')
        except OSError: pass
    else: print(line, flush=True)
def jload(p, d):
    try: return json.load(open(p))
    except Exception: return d
def jsave(p, o, mode=0o600):
    t = p + '.tmp'; json.dump(o, open(t, 'w'), indent=1); os.replace(t, p); os.chmod(p, mode)
def oc_up():
    try: c = http.client.HTTPConnection('127.0.0.1', OCPORT, timeout=2); c.request('GET', '/health'); c.getresponse().read(); return True
    except Exception: return False
GENV = {'GIT_AUTHOR_NAME': 'ocvm', 'GIT_AUTHOR_EMAIL': 'ocvm@users.noreply.github.com', 'GIT_COMMITTER_NAME': 'ocvm', 'GIT_COMMITTER_EMAIL': 'ocvm@users.noreply.github.com', 'GIT_TERMINAL_PROMPT': '0'}
WS = os.path.realpath(os.environ.get('OCA_WS') or (HOME + '/workspace'))       # the folder OpenCode works in = workspace/ of GPR
GD = STATE + '/gpr.git'; MAN = STATE + '/gpr-manifest.json'; GIDX = STATE + '/gpr.idx'
AUTOSAVE = int(os.environ.get('OCA_AUTOSAVE', '300'))                             # seconds between autosave checks
SKIPDIRS = {'.git', 'node_modules', '__pycache__', '.venv', '.ocagent-state', '.fasilos-state'}     # never synced
BIGFILE = 100 * 1024 * 1024                                                       # GitHub refuses files over 100 MiB
EMPTYTREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'; ZERO = '0' * 40; KEEP = '.gitkeep'
CUR = [None]; SIGC = {}; DIRTY = [None, 0]; SYNCB = [False]; STOPREQ = [False]
def gpr_on(): return bool(os.environ.get('GPR_REPO') and (os.environ.get('GPR_TOKEN') or os.environ.get('OCA_GPR_URL')))
def gbr(): return os.environ.get('GPR_BRANCH') or 'main'
def gref(): return 'refs/remotes/origin/' + gbr()
def gg(*a, env=None, timeout=120, inp=None):
    """git against the bare GPR dir. Returns (rc, text). Token goes in the environment only."""
    e = dict(os.environ); e.update(GENV); tok = os.environ.get('GPR_TOKEN')
    if tok:
        h = base64.b64encode(('x-access-token:' + tok).encode()).decode()
        e.update({'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'http.https://github.com/.extraheader', 'GIT_CONFIG_VALUE_0': 'AUTHORIZATION: basic ' + h})
    e.update(env or {})
    try:
        r = subprocess.run(['git', '--git-dir', GD] + list(a), input=inp, capture_output=True, text=True, encoding='utf-8', errors='surrogateescape', timeout=timeout, env=e)
        return r.returncode, ((r.stdout or '') if r.returncode == 0 else (r.stdout or '') + (r.stderr or ''))
    except Exception as x: return 1, str(x)
def clean(txt):
    t = str(txt)
    tok = os.environ.get('GPR_TOKEN')
    return t.replace(tok, '***') if tok else t
def gpr_init():
    if not os.path.isdir(GD + '/objects'):
        os.makedirs(GD, exist_ok=True); rc, o = gg('init', '--bare', '-q')
        if rc: raise RuntimeError('git init failed: ' + o[:200])
    url = os.environ.get('OCA_GPR_URL') or 'https://github.com/%s.git' % os.environ.get('GPR_REPO')
    rc, o = gg('remote', 'set-url', 'origin', url)                  # (remove + add would delete the fetched refs)
    if rc:
        rc, o = gg('remote', 'add', 'origin', url)
        if rc: raise RuntimeError('git remote failed: ' + o[:200])
def man_load():
    m = jload(MAN, {}); repo = os.environ.get('GPR_REPO') or os.environ.get('OCA_GPR_URL') or ''
    if not isinstance(m, dict) or m.get('repo') != repo or m.get('br') != gbr(): m = {'repo': repo, 'br': gbr(), 'commit': None, 'tree': None, 'files': {}}
    m.setdefault('files', {}); return m
def man_save(m): jsave(MAN, m)
def gpr_head():
    """ONE cheap request: the commit sha of the branch. Returns (sha | '' if branch missing | None on error, error text)."""
    rc, o = gg('ls-remote', 'origin', 'refs/heads/' + gbr(), timeout=60)
    if rc: return None, clean(o)
    for l in o.splitlines():
        p = l.split()
        if len(p) == 2 and len(p[0]) == 40 and p[1] == 'refs/heads/' + gbr(): return p[0], ''
    return '', ''
def gpr_fetch():
    spec = '+refs/heads/%s:%s' % (gbr(), gref())
    rc, o = gg('fetch', '--depth', '1', '--no-tags', '--filter=blob:none', 'origin', spec, timeout=180)
    if rc and 'filter' in o.lower(): rc, o = gg('fetch', '--depth', '1', '--no-tags', 'origin', spec, timeout=180)   # a server without partial clone
    return rc, clean(o)
def r_tree():
    rc, o = gg('rev-parse', '--verify', '-q', gref() + ':workspace'); return o.strip() if rc == 0 and o.strip() else EMPTYTREE
def r_map():
    rc, o = gg('ls-tree', '-r', '-z', gref() + ':workspace'); out = {}
    if rc: return out
    for e in o.split('\0'):
        if not e: continue
        meta, _, path = e.partition('\t'); p = meta.split()
        if len(p) >= 3 and p[1] == 'blob' and path != KEEP: out[path] = [p[2], p[0]]
    return out
def local_scan(st):
    """path -> [blob sha, mode, size, mtime_ns] of the files in WS. Unchanged files (same size + mtime) are not read again. Returns (map, skipped)."""
    L = {}; need = []; big = []; M = st['files']
    if not os.path.isdir(WS): return L, big
    for dp, dn, fn in os.walk(WS, followlinks=False):
        dn[:] = [d for d in dn if d not in SKIPDIRS and not os.path.islink(os.path.join(dp, d))]
        for f in fn:
            a = os.path.join(dp, f); rel = os.path.relpath(a, WS).replace(os.sep, '/')
            if rel == KEEP or '\n' in rel: continue
            try: s = os.lstat(a)
            except OSError: continue
            if not stat.S_ISREG(s.st_mode): continue
            if s.st_size > BIGFILE: big.append(rel); continue
            mode = '100755' if s.st_mode & 0o111 else '100644'; m = M.get(rel); c = SIGC.get(rel)
            if m and len(m) >= 4 and m[2] == s.st_size and m[3] == s.st_mtime_ns: L[rel] = [m[0], mode, s.st_size, s.st_mtime_ns]
            elif c and c[0] == s.st_size and c[1] == s.st_mtime_ns: L[rel] = [c[2], mode, s.st_size, s.st_mtime_ns]
            else: L[rel] = [None, mode, s.st_size, s.st_mtime_ns]; need.append(rel)
    for i in range(0, len(need), 500):
        part = need[i:i + 500]; rc, o = gg('hash-object', '--stdin-paths', inp='\n'.join(WS + '/' + p for p in part) + '\n', timeout=300); sh = o.split('\n')
        if rc or len(sh) < len(part): raise RuntimeError('could not read files: ' + clean(o)[:200])
        for p, h in zip(part, sh): L[p][0] = h.strip(); SIGC[p] = (L[p][2], L[p][3], h.strip())
    return L, sorted(big)
def gpr_dirty():
    """Files that differ from the last synced state (cheap: a stat walk, cached for 60 s). None = GPR not used."""
    if not gpr_on(): return None
    if DIRTY[0] is not None and time.time() - DIRTY[1] < 60: return DIRTY[0]
    try:
        st = man_load(); L, _ = local_scan(st); M = st['files']
        DIRTY[0] = len([p for p in L if p not in M or M[p][0] != L[p][0] or M[p][1] != L[p][1]]) + len([p for p in M if p not in L and p != KEEP])
    except Exception: DIRTY[0] = None
    DIRTY[1] = time.time(); return DIRTY[0]
def confl_name(p, stamp):
    d, _, b = p.rpartition('/'); stem, dot, ext = b.rpartition('.')
    if not dot or not stem: stem, ext = b, ''
    n = '%s.conflict-%s%s' % (stem, stamp, ('.' + ext) if ext else ''); q = (d + '/' if d else '') + n; k = 1
    while os.path.lexists(os.path.join(WS, q)):
        k += 1; q = (d + '/' if d else '') + '%s.conflict-%s-%d%s' % (stem, stamp, k, ('.' + ext) if ext else '')
    return q
def write_blob(p, sha, mode):
    dst = os.path.join(WS, p); os.makedirs(os.path.dirname(dst), exist_ok=True); tmp = dst + '.fostmp'
    e = dict(os.environ); e.update(GENV)
    tok = os.environ.get('GPR_TOKEN')
    if tok: e.update({'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'http.https://github.com/.extraheader', 'GIT_CONFIG_VALUE_0': 'AUTHORIZATION: basic ' + base64.b64encode(('x-access-token:' + tok).encode()).decode()})
    with open(tmp, 'wb') as fh: r = subprocess.run(['git', '--git-dir', GD, 'cat-file', 'blob', sha], stdout=fh, stderr=subprocess.PIPE, env=e, timeout=300)
    if r.returncode:
        try: os.remove(tmp)
        except OSError: pass
        raise RuntimeError(clean(r.stderr.decode('utf-8', 'replace'))[:150])
    os.chmod(tmp, 0o755 if mode == '100755' else 0o644); os.replace(tmp, dst); s = os.lstat(dst); return [sha, mode, s.st_size, s.st_mtime_ns]
def drop_file(p):
    a = os.path.join(WS, p)
    try: os.remove(a)
    except FileNotFoundError: pass
    d = os.path.dirname(a)
    while d != WS and d.startswith(WS + os.sep):
        try: os.rmdir(d)
        except OSError: break
        d = os.path.dirname(d)
def note_gone(p):
    """A chat file removed by the sync = the chat was deleted on the other VM (remembered until it is applied)."""
    d, _, b = p.rpartition('/')
    if d == '.oc-history' and b.endswith('.json') and SIDRE.match(b[:-5]):
        h = hload(); h['gone'][b[:-5]] = int(time.time()); jsave(HSTATE, h)
def merge_pull(st, R, L, lines):
    """Bring remote changes into WS. Never overwrites a local edit: both changed = the VM file keeps its name, the remote copy is saved as name.conflict-<stamp>.ext. Returns True when everything was applied."""
    M = st['files']; stamp = time.strftime('%Y%m%d-%H%M%S'); got = rem = 0; conf = []; fails = []
    for p in sorted(set(R) | set(M)):
        m = M.get(p); r = R.get(p); l = L.get(p); ms = m[0] if m else None; rs = r[0] if r else None; ls = l[0] if l else None
        if rs == ms: continue                                    # remote did not change this file
        try:
            if ls == ms:                                         # local did not change it: take the remote version
                if r is None: drop_file(p); M.pop(p, None); rem += 1; note_gone(p)
                else: M[p] = write_blob(p, r[0], r[1]); got += 1
            elif ls == rs: M[p] = [rs] + list(l[1:4])            # both sides ended up the same
            elif r is None: M.pop(p, None)                       # remote deleted, VM edited: keep the VM file (it counts as new and is pushed again)
            elif l is None: M[p] = write_blob(p, r[0], r[1]); got += 1   # VM deleted, remote edited: the edit wins, nothing is lost
            else:                                                # both edited differently
                c = confl_name(p, stamp); write_blob(c, r[0], r[1]); M[p] = [r[0], r[1], 0, 0]; conf.append((p, c)); got += 1
        except Exception as x: fails.append('%s (%s)' % (p, str(x)[:60]))
    if got or rem: lines.append('pulled %d file(s)%s' % (got, ', removed %d' % rem if rem else ''))
    for p, c in conf: lines.append('CONFLICT %s: VM version kept, other saved as %s' % (p, c))
    if fails: lines.append('could not apply: ' + ', '.join(fails[:5]))
    return not fails
def gpr_push(st, L, lines):
    """Push only if WS differs from the last synced state. Returns 'none' | 'ok' | 'rejected' | 'error: ...'."""
    M = st['files']; same = lambda p: p in M and M[p][0] == L[p][0] and M[p][1] == L[p][1]
    up = [p for p in sorted(L) if not same(p)]; rm = [p for p in sorted(M) if p not in L and p != KEEP]
    if not up and not rm: return 'none'
    try: os.remove(GIDX)
    except FileNotFoundError: pass
    env = {'GIT_INDEX_FILE': GIDX}; rc, o = gg('read-tree', gref(), env=env)
    if rc: return 'error: read-tree ' + clean(o)[:200]
    ent = []
    if up:
        rc, o = gg('hash-object', '-w', '--stdin-paths', inp='\n'.join(WS + '/' + p for p in up) + '\n', env=env, timeout=300); sh = o.split('\n')
        if rc or len(sh) < len(up): return 'error: hash-object ' + clean(o)[:200]
        for p, h in zip(up, sh): L[p][0] = h.strip(); ent.append('%s %s\tworkspace/%s\0' % (L[p][1], h.strip(), p))
    for p in rm: ent.append('0 %s\tworkspace/%s\0' % (ZERO, p))
    rc, o = gg('ls-files', '--stage', '--', 'workspace/' + KEEP, env=env)
    if rc == 0 and not o.strip():
        rc, h = gg('hash-object', '-w', '--stdin', inp='\n', env=env)
        if rc == 0: ent.append('100644 %s\tworkspace/%s\0' % (h.strip(), KEEP))
    rc, o = gg('update-index', '--add', '-z', '--index-info', inp=''.join(ent), env=env)
    if rc: return 'error: update-index ' + clean(o)[:200]
    rc, tree = gg('write-tree', env=env)
    if rc: return 'error: write-tree ' + clean(tree)[:200]
    tree = tree.strip(); rc, parent = gg('rev-parse', gref()); rc2, ptree = gg('rev-parse', gref() + '^{tree}')
    if rc or rc2: return 'error: no remote commit'
    parent = parent.strip()
    if tree == ptree.strip(): return 'none'
    rc, c = gg('commit-tree', tree, '-p', parent, '-m', 'FasilOS VM sync: %d changed, %d removed' % (len(up), len(rm)), env=env)
    if rc: return 'error: commit ' + clean(c)[:200]
    c = c.strip(); rc, o = gg('push', 'origin', '%s:refs/heads/%s' % (c, gbr()), timeout=240)
    if rc:
        low = o.lower()
        if 'rejected' in low or 'non-fast-forward' in low or 'fetch first' in low or 'stale info' in low: return 'rejected'
        return 'error: push failed: ' + clean(o)[:250]
    gg('update-ref', gref(), c)
    for p in up: M[p] = list(L[p])
    for p in rm: M.pop(p, None)
    rc, wt = gg('rev-parse', c + ':workspace'); st['commit'] = c; st['tree'] = wt.strip() if rc == 0 else None
    st['n'] = int(st.get('n') or 0) + 1
    lines.append('pushed %d file(s)%s (commit %s)' % (len(up), ', removed %d' % len(rm) if rm else '', c[:7])); return 'ok'

# ---------- shared OpenCode history + skills (Phase 2): one JSON file per chat inside the synced workspace ----------
HSTATE = STATE + '/oc-history.json'; HBUSY = [False]; QUIET = 20; HEVERY = 30
SIDRE = re.compile(r'^ses_[A-Za-z0-9_-]+$')     # *.conflict-* names contain a dot, so they never match
def hdir(): return os.path.join(WS, '.oc-history')
def hload():
    h = jload(HSTATE, {}); h = h if isinstance(h, dict) else {}
    for k in ('s', 'gone', 'bad'): h.setdefault(k, {})
    return h
def oc_cli(st, op, *a):
    """One OpenCode 2 session command against OUR server (so we see the chats the phone sees). Output goes to a file: a big export must not be cut at a pipe buffer."""
    d = {'list': ['session', 'list', '--format', 'json', '--max-count', '100000'], 'delete': ['session', 'delete'], 'export': ['session', 'export'], 'import': ['session', 'import']}
    try:
        with tempfile.TemporaryFile() as out:
            r = subprocess.run([OCBIN, '--server', 'http://127.0.0.1:%d' % OCPORT] + d[op] + list(a), cwd=WS, env=dict(os.environ, BROWSER='/bin/true'), stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.PIPE, timeout=120)
            out.seek(0); txt = out.read().decode('utf-8', 'replace')
        if r.returncode: log('opencode session', op, 'failed:', clean(r.stderr.decode('utf-8', 'replace').strip()[-200:].replace('\n', ' | ')))
        return r.returncode, txt
    except Exception as e: log('opencode session', op, 'error', repr(e)[:120]); return 1, ''
def h_list(st):
    """{id: last update (ms)} or None when the list cannot be trusted (then nothing is touched)."""
    rc, o = oc_cli(st, 'list')
    if rc: return None
    if not o.strip(): return {}
    try:
        out = {}
        for x in json.loads(o[o.index('['):]):
            out[str(x['id'])] = x.get('updated') or (x.get('time') or {}).get('updated') or 0
        return {k: v for k, v in out.items() if SIDRE.match(k)}
    except Exception: return None
def h_parse(txt, sid):
    try:
        j = json.loads(txt[txt.index('{'):]); return j if j['info']['id'] == sid else None
    except Exception: return None
def h_hash(j):
    """Content hash that ignores what import rewrites (update time, project, folder)."""
    i = {k: v for k, v in j.get('info', {}).items() if k not in ('time', 'projectID', 'directory', 'location')}
    return hashlib.sha256(json.dumps(dict(j, info=i), sort_keys=True).encode()).hexdigest()
def h_export(st, sid):
    rc, o = oc_cli(st, 'export', sid)
    return (o[o.index('{'):], h_parse(o, sid)) if rc == 0 and h_parse(o, sid) else (None, None)
def h_read(p):
    try:
        if os.path.islink(p) or os.path.getsize(p) > BIGFILE: return None
        return open(p, encoding='utf-8').read()
    except (OSError, UnicodeError): return None
SNAPKEEP = 2; SNAPGAP = 900      # 9.0.7 (B4): 2 snapshots per chat (was 3), at most one per 15 minutes
def snap(p):
    """Keep the old content of a chat file before it is replaced: .oc-history/.snapshots/<chat id>/<stamp>.json, the last SNAPKEEP, at most one per SNAPGAP seconds."""
    try:
        if not os.path.isfile(p): return
        sid = os.path.basename(p)[:-5]
        if not SIDRE.match(sid): return
        d = os.path.join(os.path.dirname(p), '.snapshots', sid); os.makedirs(d, exist_ok=True)
        old = sorted(f for f in os.listdir(d) if f.endswith('.json'))
        if old and time.time() - os.path.getmtime(os.path.join(d, old[-1])) < SNAPGAP: return
        shutil.copy2(p, os.path.join(d, time.strftime('%Y%m%d-%H%M%S') + '.json'))
        old = sorted(f for f in os.listdir(d) if f.endswith('.json'))
        for f in old[:-SNAPKEEP]: os.remove(os.path.join(d, f))      # only this chat's oldest snapshot, never a bulk delete
    except Exception as e: log('history: snapshot skipped', repr(e)[:80])
def h_write(p, txt):
    if len(txt.encode()) > BIGFILE: log('history: chat over 100 MB, not shared:', os.path.basename(p)); return False
    os.makedirs(os.path.dirname(p), exist_ok=True); t = p + '.fostmp'
    try:                                   # 9.0.7 (B4): only the time changed = same chat = do not rewrite the file (every rewrite is a new copy in GPR history)
        if os.path.isfile(p):
            a = h_parse(txt, os.path.basename(p)[:-5]); b = h_parse(h_read(p) or '', os.path.basename(p)[:-5])
            if a and b and h_hash(a) == h_hash(b): return True
    except Exception: pass
    snap(p)
    open(t, 'w', encoding='utf-8').write(txt); os.replace(t, p); return True
def fsha(txt): return hashlib.sha256(txt.encode()).hexdigest()
def h_dbid():
    out = []
    for p in glob.glob(DATA + '/opencode/*.db'):
        try: s = os.stat(p); out.append('%s:%d' % (os.path.basename(p), s.st_ino))
        except OSError: pass
    return sorted(out)
def real_ms(j):
    """9.0.6: the REAL last-activity time of a chat (ms) from the chat file: the newest message time. `import` stamps the import time as `updated`, so info.time.updated is only a fallback."""
    best = 0
    def num(v): return int(v) if isinstance(v, (int, float)) and 10**11 < v < 10**14 else 0
    try:
        def walk(o):   # 9.1.2: any message shape: every `time` object below the chat header
            nonlocal best
            if isinstance(o, dict):
                t = o.get('time')
                if isinstance(t, dict):
                    for k in ('completed', 'created', 'end', 'start'): best = max(best, num(t.get(k)))
                for v in o.values(): walk(v)
            elif isinstance(o, list):
                for v in o: walk(v)
        walk({k: v for k, v in j.items() if k != 'info'})
        if not best:
            t = (j.get('info') or {}).get('time') or {}
            best = max(num(t.get('updated')), num(t.get('created')))
    except Exception: pass
    return best
def h_settime(sid, ms):
    """9.0.6: write the real last-activity time back into OpenCode's own database after an import (SCHEMA CHECKED AT RUN TIME: only a `session` table with an `id` and a time_updated / updated column is touched; anything else = nothing changed, a plain log line).
    UNVERIFIED against the real @opencode/cli database (sandbox has no network): the owner's first run shows it in sync.log."""
    if not ms or not SIDRE.match(sid): return False
    import sqlite3
    done = False
    for dbp in glob.glob(DATA + '/opencode/*.db'):
        try:
            c = sqlite3.connect(dbp, timeout=10)
            try:
                for tb in [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%session%'")]:   # 9.1.2: table name differs by version
                    cols = [r[1] for r in c.execute('PRAGMA table_info("%s")' % tb)]
                    col = next((k for k in ('time_updated', 'updated', 'time_update') if k in cols), None)
                    if not col or 'id' not in cols: continue
                    n = c.execute('UPDATE "%s" SET %s=? WHERE id=?' % (tb, col), (int(ms), sid)).rowcount; c.commit(); done = done or n > 0
            finally: c.close()
        except Exception as e: log('history: time fix skipped', repr(e)[:80])
    return done
def h_fix_after(st, sid, path):
    """after an import: put the real time of the chat file back; remember what the list says now"""
    try:
        j = h_parse(h_read(path) or '', sid)
        ms = real_ms(j) if j else 0
        if ms and h_settime(sid, ms): IMPORTED[sid] = ms
    except Exception as e: log('history: time fix error', repr(e)[:80])
def h_import(st, sid, path, replace):
    """Import a chat file. replace=True: the local chat is deleted first (v2 refuses an existing id) and put back if the import fails."""
    back = None
    if replace:
        txt, _ = h_export(st, sid)
        if not txt: return False
        back = STATE + '/hist-backup-%s.json' % sid; open(back, 'w', encoding='utf-8').write(txt)
        if oc_cli(st, 'delete', sid)[0]: return False
    rc, _ = oc_cli(st, 'import', path); now = h_list(st)
    if now and sid in now: IMPORTED[sid] = now[sid]
    ok = rc == 0 and now is not None and sid in now
    if ok: h_fix_after(st, sid, path)
    if ok: now = h_list(st) or now
    if back:
        if not ok and oc_cli(st, 'import', back)[0]: log('history: restore failed, copy kept at', back)
        else: os.remove(back)
    return ok

def hist_cycle(st, force=False):
    """Make the local chats and workspace/.oc-history agree. force=True ignores the quiet time (VM is stopping)."""
    if HBUSY[0] or OCBUSY[0] or not gpr_on() or not os.path.isdir(WS) or not oc_up(): return
    HBUSY[0] = True
    try:
        L = h_list(st)
        if L is None: return
        h = hload(); S = h['s']; db = h_dbid()
        if h.get('db') and db and not set(db) & set(h['db']): log('history: new OpenCode database, importing again (nothing deleted)'); S.clear()
        if db: h['db'] = db
        D = hdir(); F = set()
        if os.path.isdir(D): F = {f[:-5] for f in os.listdir(D) if f.endswith('.json') and SIDRE.match(f[:-5])}
        gone_here = [x for x in S if x not in L and x in F]          # deleted on this VM
        gone_there = [x for x in h['gone'] if x in L and x not in F] # deleted on the other VM (the sync removed the file)
        def mass(l): return len(l) > 5 and len(l) * 2 > len(S)
        for l, n in ((gone_here, 'here'), (gone_there, 'on the other VM')):
            if mass(l): log('history: %d chats disappeared %s at once: nothing deleted (safety)' % (len(l), n))
        trust = bool(L) or (len(S) == 1 and bool(db))               # an empty list only counts for the single known chat in the same database
        def changed(sid): return sid not in S or S[sid].get('u') != L[sid]
        def quiet(sid): return force or not isinstance(L[sid], (int, float)) or time.time() - L[sid] / 1000 >= QUIET
        for sid in sorted(set(L) | F):
            p = os.path.join(D, sid + '.json')
            try:
                txt = h_read(p) if sid in F else None
                if sid in F and txt is None: continue
                if sid in L and sid not in F:
                    if sid in h['gone'] and not changed(sid):
                        if not mass(gone_there) and oc_cli(st, 'delete', sid)[0] == 0: S.pop(sid, None); h['gone'].pop(sid); log('history: deleted', sid)
                    elif quiet(sid):
                        new, j = h_export(st, sid)
                        if new and h_write(p, new): S[sid] = {'u': L[sid], 'f': fsha(new)}; h['gone'].pop(sid, None)
                    continue
                j = h_parse(txt, sid); f = fsha(txt)
                if j is None: continue
                if sid not in L:
                    if sid in S and S[sid].get('f') == f:            # deleted here, not edited elsewhere
                        if trust and not mass(gone_here) and h_export(st, sid)[0] is None: os.remove(p); S.pop(sid); log('history: removed shared copy of', sid)
                    elif h['bad'].get(sid) != f:
                        if h_import(st, sid, p, False):
                            now = h_list(st) or {}; S[sid] = {'u': now.get(sid), 'f': f}; h['bad'].pop(sid, None); log('history: imported', sid)
                        else: h['bad'][sid] = f; S.pop(sid, None)
                    continue
                h['gone'].pop(sid, None)
                remote = sid not in S or S[sid].get('f') != f
                if not remote and not changed(sid): continue
                if not quiet(sid): continue
                new, mine = h_export(st, sid)
                if not new: continue
                if h_hash(mine) == h_hash(j): S[sid] = {'u': L[sid], 'f': f}; continue
                take = remote and (not changed(sid) if sid in S else len(j.get('messages') or []) > len(mine.get('messages') or []))
                if take:
                    if h['bad'].get(sid) == f: continue
                    if h_import(st, sid, p, True): now = h_list(st) or {}; S[sid] = {'u': now.get(sid), 'f': f}; log('history: updated', sid)
                    else: h['bad'][sid] = f
                else:
                    if remote:                                       # both sides differ: keep the other copy too
                        h_write(os.path.join(D, '%s.conflict-%s.json' % (sid, time.strftime('%Y%m%d-%H%M%S'))), txt); log('history: conflict on', sid)
                    if h_write(p, new): S[sid] = {'u': L[sid], 'f': fsha(new)}
            except Exception as e: log('history error', sid, repr(e)[:120])
        for sid in list(S):
            if sid not in L and sid not in F: S.pop(sid)
        for sid in list(h['gone']):
            if sid not in L: h['gone'].pop(sid)
        jsave(HSTATE, h); DIRTY[0] = None
    finally:
        HBUSY[0] = False

SHARED = (('skills', '.config/opencode/skills'), ('agent', '.config/opencode/agent'), ('agents', '.config/opencode/agents'),
          ('command', '.config/opencode/command'), ('commands', '.config/opencode/commands'),
          ('claude-skills', '.claude/skills'), ('agents-skills', '.agents/skills'))
def skills_link():
    """The real skill / agent / command folders live in workspace/.oc-config; the home folders are links to them."""
    if not gpr_on() or not os.path.isdir(WS): return
    for name, rel in SHARED:
        try:
            real = os.path.join(WS, '.oc-config', name); home = os.path.join(HOME, rel)
            os.makedirs(real, exist_ok=True); os.makedirs(os.path.dirname(home), exist_ok=True)
            if os.path.islink(home):
                if os.path.realpath(home) != os.path.realpath(real): log('shared folder: %s is a link to somewhere else, left alone' % home)
                continue
            if os.path.isdir(home):                                  # first time: move what is already there, never overwrite
                for e in os.listdir(home):
                    a = os.path.join(home, e); b = os.path.join(real, e)
                    if os.path.lexists(b): b += '.conflict-' + time.strftime('%Y%m%d-%H%M%S')
                    if os.path.islink(a):
                        if os.path.isdir(a): shutil.copytree(a, b); os.remove(a)
                        elif os.path.isfile(a): shutil.copy2(a, b); os.remove(a)
                        else: os.remove(a)
                    else: shutil.move(a, b)
                os.rmdir(home)
            os.symlink(real, home)
        except Exception as e: log('shared folder error', name, repr(e)[:120])


def _gpr_sync(why='manual'):
    """pull the remote delta, then push only if the VM changed something. Returns (ok, text). Nothing to do = 'Already synced'."""
    if not gpr_on(): return False, 'GPR storage is not set up on this VM. Set it in Telegram > Settings > GPR storage, then Re-initialize the VM.'
    if SYNCB[0]: return False, 'a sync is already running'
    SYNCB[0] = True; lines = []; ok = True
    try:
        gpr_init(); os.makedirs(WS, exist_ok=True); st = man_load()
        for attempt in range(3):
            head, err = gpr_head()
            if head is None: return False, 'cannot reach GPR storage: ' + err[:200]
            if head == '': return False, 'GPR storage has no branch "%s" yet. Create the folders in Telegram > Settings > GPR storage.' % gbr()
            if head != st.get('commit'):
                rc, o = gpr_fetch()
                if rc: return False, 'fetch failed: ' + o[:250]
                tree = r_tree()
                if tree != st.get('tree'):                      # the workspace folder changed on GPR: only then anything is read
                    L, _ = local_scan(st)
                    if merge_pull(st, r_map(), L, lines): st['tree'] = tree
                    else: ok = False
                st['commit'] = head; man_save(st)
            L, big = local_scan(st); res = gpr_push(st, L, lines); man_save(st); DIRTY[0] = None
            if res == 'rejected': st['commit'] = None; continue    # GPR moved while we pushed: pull again, push again
            if res.startswith('error'): return False, '\n'.join(lines + [res[7:] if res.startswith('error: ') else res])
            if big: lines.append('skipped (over 100 MB, GitHub refuses it): ' + ', '.join(big[:5]))
            return ok, ('\n'.join(lines) if lines else 'Already synced')
        return False, '\n'.join(lines + ['GPR changed too often while pushing. Try again.'])
    except Exception as e: return False, '\n'.join(lines + ['sync error: ' + clean(repr(e))[:200]])
    finally:
        SYNCB[0] = False


# ---------- 9.0.7 (B2): keep GPR history small. ONE new root commit with the CURRENT tree replaces the whole history ----------
COMPACT_AT = int(os.environ.get('OCA_COMPACT_AT', '60'))      # pushes since the last compaction (each push = one more copy of every changed chat file)
BACKUP_BR = 'fasilos-backup'
def compact_due():
    try: return int(man_load().get('n') or 0) >= COMPACT_AT
    except Exception: return False
def compact(force=False):
    """Safe order: backup branch -> new root commit (same tree) -> verify tree equal -> push with lease -> verify -> delete backup.
    Never runs while a sync is running. Returns (done, text). Space on GitHub is freed only when GitHub collects the unreachable objects (its schedule, not instant)."""
    if not gpr_on(): return False, 'GPR storage is not set up'
    if SYNCB[0]: return False, 'compact skipped: a sync is running'
    st = man_load()
    if not force and int(st.get('n') or 0) < COMPACT_AT: return False, ''
    SYNCB[0] = True
    try:
        gpr_init(); head, err = gpr_head()
        if not head: return False, 'compact skipped: ' + (err[:150] or 'no branch')
        rc, o = gpr_fetch()
        if rc: return False, 'compact skipped: fetch failed ' + o[:150]
        rc, old = gg('rev-parse', gref()); rc2, otree = gg('rev-parse', gref() + '^{tree}')
        if rc or rc2: return False, 'compact skipped: no remote commit'
        old = old.strip(); otree = otree.strip()
        if old != head: return False, 'compact skipped: GPR moved'
        rc, o = gg('push', 'origin', ':refs/heads/' + BACKUP_BR, timeout=120)       # a leftover backup of an earlier failed run
        rc, o = gg('push', 'origin', '%s:refs/heads/%s' % (old, BACKUP_BR), timeout=240)
        if rc: return False, 'compact skipped: could not write the backup branch ' + clean(o)[:150]
        rc, c = gg('commit-tree', otree, '-m', 'FasilOS storage: history compacted')
        if rc: return False, 'compact stopped: ' + clean(c)[:150]
        c = c.strip(); rc, nt = gg('rev-parse', c + '^{tree}')
        if rc or nt.strip() != otree: return False, 'compact stopped: new tree differs, nothing changed'
        rc, o = gg('push', '--force-with-lease=refs/heads/%s:%s' % (gbr(), old), 'origin', '%s:refs/heads/%s' % (c, gbr()), timeout=300)
        if rc: return False, 'compact stopped: push refused, old history kept (%s)' % clean(o)[:120]
        h2, err = gpr_head()
        if h2 != c: return False, 'compact: could not verify the push, backup branch kept (%s)' % BACKUP_BR
        gg('update-ref', gref(), c); gg('push', 'origin', ':refs/heads/' + BACKUP_BR, timeout=120)
        st['commit'] = c; st['n'] = 0; man_save(st)
        return True, 'history compacted (old copies are freed by GitHub later)'
    except Exception as e: return False, 'compact error: ' + clean(repr(e))[:150]
    finally: SYNCB[0] = False

# ---------- entry points used by the runner (src/runner/ocrun.py) ----------
def sync_all(why='auto'):
    """Chats are exported before the sync and imported / deleted after it. Returns (ok, text)."""
    st = {}
    try: hist_cycle(st, why == 'stop')
    except Exception as e: log('history error', repr(e)[:150])
    ok, txt = _gpr_sync(why)
    if why != 'stop':
        try: skills_link(); hist_cycle(st)
        except Exception as e: log('history error', repr(e)[:150])
    if why == 'stop' and ok and compact_due():
        d, t = compact(False)
        if t: txt = (txt + '\n' if txt else '') + t
    return ok, txt
def restore():
    """Start of a session: bring workspace/ (with .oc-history) from GPR. Returns (ok, text). The runner imports the chats once the server is up (hist_cycle)."""
    return _gpr_sync('start')
def dirty(): return gpr_dirty()
def export_all():
    """Final export of every chat to workspace/.oc-history (no waiting for the quiet time)."""
    st = {}
    try: hist_cycle(st, True)
    except Exception as e: log('history error', repr(e)[:150])
