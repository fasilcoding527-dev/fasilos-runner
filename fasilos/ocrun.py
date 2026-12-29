# FasilOS OpenCode 2 runner (Phase 2, 8.4.0; permanent phone address added in Phase 3, 8.5.0). Source of src/p40run.js (build-runner.mjs): edit THIS file, then run `node build-runner.mjs`.
# Runs on a GitHub Actions Linux runner in the owner's PUBLIC Actions repo. Rules (PLAN H5):
#   - no secret, no password, no file name, no chat id and no address is ever printed (this log is public). Only fixed status words and numbers.
#   - secrets arrive ONCE over HTTPS in the answer to `hello` (single use, first minutes only) and are masked in the log at once.
#   - the only thing that is read from the public repo at run time is the order file fasilos/oc-cmd.json (sid, save, stop).
# Stages (each timed, sent to the Worker once inside `ready`): bin (OpenCode program), restore (workspace + chats from GPR), server, remote (phone address).
import shlex
import os, io, sys, re, json, time, hmac, base64, shutil, signal, hashlib, tarfile, tempfile, threading, subprocess, urllib.request, urllib.error
URL = os.environ.pop('FASIL_URL').rstrip('/'); KEY = os.environ.pop('FASIL_KEY'); SID = os.environ['FASIL_SID']
TOK = hmac.new(KEY.encode(), SID.encode(), hashlib.sha256).hexdigest(); del KEY
T0 = time.time(); HOME = os.path.expanduser('~')
GH_API = os.environ.get('FASIL_GH_API', 'https://api.github.com')
TICK = float(os.environ.get('FASIL_TICK', '10'))            # seconds between loop rounds
ORDER_EVERY = float(os.environ.get('FASIL_ORDER_EVERY', '15'))
SAVE_EVERY = float(os.environ.get('FASIL_SAVE_EVERY', '60'))   # a changed workspace / chat is pushed after at most this long
FULL_EVERY = float(os.environ.get('FASIL_FULL_EVERY', '300'))  # a full sync (also pulls what the Files app changed) at least this often
HIST_EVERY = float(os.environ.get('FASIL_HIST_EVERY', '30'))   # chats are looked at this often (local command, no network)
REPORT_EVERY = float(os.environ.get('FASIL_REPORT_EVERY', '300'))  # at most one `saved` report to the Worker per this many seconds
SECRETS = set()
def mask(v):
    v = str(v or '')
    if len(v) >= 4 and v not in SECRETS:
        SECRETS.add(v); print('::add-mask::' + v.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A'), flush=True)
def scrub(t):
    t = str(t)
    for s in sorted(SECRETS, key=len, reverse=True): t = t.replace(s, '***')
    t = re.sub(r'tskey-[A-Za-z0-9_?=&-]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}', '***', t)
    return t
def say(*a): print('[fasilos]', *[scrub(x) for x in a], flush=True)
def call(body, tries=3):
    body = dict(body, sid=SID); last = None
    for i in range(tries):
        try:
            r = urllib.request.Request(URL + '/agent/oc', data=json.dumps(body).encode(), method='POST', headers={'Authorization': 'Bearer ' + TOK, 'Content-Type': 'application/json', 'User-Agent': 'fasilos-oc'})
            return json.load(urllib.request.urlopen(r, timeout=60))
        except Exception as e:
            last = e; time.sleep(min(5, 1 + i * 2) if os.environ.get('FASIL_TICK') is None else 0.2)
    raise RuntimeError('the FasilOS Worker did not answer (%s)' % type(last).__name__)
STOP = {'now': False, 'why': ''}
def on_signal(n, f): STOP['now'] = True; STOP['why'] = 'cancel'
for _s in (signal.SIGINT, signal.SIGTERM): signal.signal(_s, on_signal)
def die(msg, code=1):
    say('FAILED:', msg)
    try: call({'op': 'bye', 'error': scrub(msg)[:300]}, tries=2)
    except Exception: pass
    sys.exit(code)

# ---------- 1. hello (single use) ----------
h = call({'op': 'hello', 'run': os.environ.get('GITHUB_RUN_ID', '')})
if h.get('stop'): say('the Worker says: do not start (session is over)'); sys.exit(0)
PW = h['password']; mask(PW)
GPR = h.get('gpr') or {}; mask(GPR.get('token'))
PAY = h.get('payload') or {}; ENVK = PAY.get('env') or {}
for v in ENVK.values(): mask(v)
IDB = h.get('id') or None            # Phase 3: the saved OpenTunnel identity (same phone address every session); None the first time
TSK = str(h.get('ts') or ''); mask(TSK)   # 9.0.1: Tailscale key (fixed address). Arrives once, in the answer to hello.
TSS = h.get('tss')   # 9.0.4: the saved tailscaled node-state (same Tailscale DEVICE every session -> the hostname can no longer drift)
PIN = h['pin']; CFG = h.get('cfg') or {}; MINS = float(h.get('mins') or 350)
SOFT = min(MINS * 60, 350 * 60)           # PLAN 2.3: stop accepting at about 5 h 50 and save (the job itself is allowed 355 min)
PORT = int(os.environ.get('FASIL_OC_PORT', '4096')); LOCAL = 'http://127.0.0.1:%d' % PORT
WS = os.path.join(HOME, 'workspace'); STATE = os.path.join(HOME, '.fasilos-state'); os.makedirs(WS, exist_ok=True); os.makedirs(STATE, exist_ok=True)
TIMES = {}
def stage(name, t): TIMES[name] = round(time.time() - t, 1); say('stage', name, 'done in', TIMES[name], 's')

# ---------- 2. the OpenCode program: cached, else ONLY the one platform tarball (about 130 MB), never the 1.1 GB npm install ----------
def avx2():
    try: return bool(re.search(r'(^|\s)avx2(\s|$)', open('/proc/cpuinfo').read(), re.I))
    except OSError: return False
def get_bin():
    t = time.time(); ov = os.environ.get('FASIL_OC_BIN')
    if ov: stage('bin', t); return ov
    ver = PIN['ver']; pkg = '@opencode/cli-linux-x64' + ('' if avx2() else '-baseline')
    root = os.path.join(HOME, '.fasilos-oc', ver + ('' if avx2() else '-baseline')); exe = os.path.join(root, 'opencode')
    def ok():
        try: return subprocess.run([exe, '--version'], capture_output=True, text=True, timeout=30).stdout.strip().endswith(ver)
        except Exception: return False
    cached = os.path.isfile(exe) and ok(); TIMES['cached'] = 1 if cached else 0
    if not cached:
        os.makedirs(root, exist_ok=True)
        with tempfile.TemporaryDirectory() as d:
            last = ''
            for i in range(3):
                r = subprocess.run(['npm', 'pack', '%s@%s' % (pkg, ver), '--silent', '--ignore-scripts'], cwd=d, capture_output=True, text=True, timeout=300)
                if r.returncode == 0 and r.stdout.strip(): break
                last = (r.stderr or r.stdout)[-200:]; time.sleep(3)
            else: die('Could not download OpenCode %s (%s). Nothing else was installed.' % (ver, scrub(last).strip().replace('\n', ' ')))
            tgz = os.path.join(d, r.stdout.strip().splitlines()[-1])
            with tarfile.open(tgz) as tf:
                m = tf.getmember('package/bin/opencode'); m.name = 'opencode'; tf.extract(m, root)
        os.chmod(exe, 0o755)
        if not ok(): die('The downloaded OpenCode program does not report version %s. Not started.' % ver)
    stage('bin', t); return exe

# ---------- 3. config + environment of the server ----------
def write_config():
    cd = os.path.join(os.environ.get('XDG_CONFIG_HOME') or os.path.join(HOME, '.config'), 'opencode'); os.makedirs(cd, exist_ok=True)
    cfg = {'$schema': 'https://opencode.ai/config.json'}; cfg['provider'] = (PAY.get('config') or {}).get('provider', {}); cfg['enabled_providers'] = (PAY.get('config') or {}).get('enabled_providers', ['opencode'])
    with open(os.path.join(cd, 'opencode.json'), 'w') as f: json.dump(cfg, f, indent=1)    # contains {env:NAME} placeholders only, never a key
BIN = get_bin(); write_config()
senv = dict(os.environ, BROWSER='/bin/true', OPENCODE_SERVER_PASSWORD=PW, OPENCODE_PASSWORD=PW, **{k: str(v) for k, v in ENVK.items()})
os.environ.update(OPENCODE_PASSWORD=PW, OCA_STATE=STATE, OCA_WS=WS, OCA_PORT=str(PORT), OCA_BIN=BIN, OCA_QUIET='1')   # the sync module reads these when it is imported
if GPR.get('repo'): os.environ.update(GPR_REPO=GPR['repo'], GPR_TOKEN=GPR.get('token') or '', GPR_BRANCH=GPR.get('br') or 'main')
if GPR.get('url'): os.environ['OCA_GPR_URL'] = GPR['url']        # tests only: a local bare repo
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ocsync

# ---------- 4. restore (workspace + chat files) and the server, in parallel ----------
SRV = {'p': None, 'up': False, 'err': ''}
def start_server():
    t = time.time()
    try:
        lf = open(os.path.join(STATE, 'server.log'), 'ab')
        SRV['p'] = subprocess.Popen([BIN, 'serve', '--hostname', '127.0.0.1', '--port', str(PORT)], cwd=WS, env=senv, stdin=subprocess.DEVNULL, stdout=lf, stderr=lf, start_new_session=True)
        for _ in range(240):
            if SRV['p'].poll() is not None: SRV['err'] = 'the OpenCode server stopped right after it started'; return
            if ocsync.oc_up(): SRV['up'] = True; stage('server', t); return
            time.sleep(0.25)
        SRV['err'] = 'the OpenCode server did not answer in 60 seconds'
    except Exception as e: SRV['err'] = 'the OpenCode server could not start (%s)' % type(e).__name__
th = threading.Thread(target=start_server, daemon=True); th.start()
tr = time.time(); RES = {'ok': True, 'txt': ''}
if GPR.get('repo') or GPR.get('url'):
    ok, txt = ocsync.restore(); RES.update(ok=ok, txt=txt)
    if ok and CFG.get('compact'):                      # 9.0.7: the owner tapped "Clean history" (nothing has been changed yet in this session, so nothing is lost)
        d, t = ocsync.compact(True); RES['txt'] = (RES['txt'] + ' | ' if RES['txt'] else '') + (t or 'compact: nothing done')
else: RES.update(ok=False, txt='GPR storage is not set up')
th.join(75)
if not RES['ok']: die('Your files and chats could NOT be restored from GPR storage (%s). OpenCode was not started so nothing can be overwritten.' % scrub(RES['txt'])[:160])
if not SRV['up']: die(SRV['err'] or 'the OpenCode server did not start')
try: ocsync.hist_cycle({}, True)        # chats: import what is in workspace/.oc-history that this machine does not have yet
except Exception as e: say('chat restore error', type(e).__name__)
stage('restore', tr)

# ---------- 5. phone address. PERMANENT since Phase 3 (8.5.0): the OpenTunnel identity of OpenCode is a small folder
#   $XDG_DATA_HOME/opentunnel/default/ = tunnel.json, token, private-key.pem, certificate.pem, chain.pem (read from the real 2.6.7 program, docs/OC2-FACTS.md).
#   It is restored from the Worker (encrypted there with MASTER_KEY) BEFORE `pair --remote`, and sent back after it and at the end (certificate renewal).
#   UNVERIFIED on the real internet (`pair --remote` was never run): that the restored folder gives the same address. If it does not, the Worker says "address changed".
#   Never printed: the files and the command output hold secrets. ----------
OT = os.path.join(os.environ.get('XDG_DATA_HOME') or os.path.join(HOME, '.local', 'share'), 'opentunnel')
IDF = ('tunnel.json', 'token', 'private-key.pem', 'certificate.pem', 'chain.pem'); IDNEED = ('tunnel.json', 'token', 'private-key.pem', 'certificate.pem'); IDMAX = 20000
ID = {'restored': False, 'sha': '', 'saved': False, 'err': ''}
def id_pack():
    d = os.path.join(OT, 'default')
    if not all(os.path.isfile(os.path.join(d, f)) for f in IDNEED): return None
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as tf:
        for f in IDF:
            p = os.path.join(d, f)
            if not os.path.isfile(p): continue
            if os.path.getsize(p) > IDMAX: return None
            ti = tf.gettarinfo(p, arcname='default/' + f); ti.uid = ti.gid = 0; ti.uname = ti.gname = ''; ti.mtime = 0; ti.mode = 0o600
            with open(p, 'rb') as fh: tf.addfile(ti, fh)
    b64 = base64.b64encode(buf.getvalue()).decode()
    return b64, hashlib.sha256(b64.encode()).hexdigest()
def id_unpack(b64):
    """only the five known file names, regular files, small: nothing else is ever written"""
    tf = tarfile.open(fileobj=io.BytesIO(base64.b64decode(b64)), mode='r'); got = {}
    for m in tf.getmembers():
        nm = m.name.split('/')[-1]
        if not m.isfile() or m.name != 'default/' + nm or nm not in IDF or m.size > IDMAX: raise ValueError('unexpected entry in the saved identity')
        got[nm] = tf.extractfile(m).read()
    if not all(f in got for f in IDNEED): raise ValueError('the saved identity is incomplete')
    json.loads(got['tunnel.json'])
    d = os.path.join(OT, 'default'); shutil.rmtree(d, ignore_errors=True); os.makedirs(d, mode=0o700, exist_ok=True)
    for nm, data in got.items():
        fd = os.open(os.path.join(d, nm), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'wb') as fh: fh.write(data)
    mask(got['token'].decode(errors='ignore').strip())
def id_restore():
    if not IDB: return False
    try:
        if hashlib.sha256(str(IDB.get('b64')).encode()).hexdigest() != IDB.get('sha'): raise ValueError('checksum does not match')
        id_unpack(IDB['b64']); ID['sha'] = IDB['sha']; say('phone address identity restored'); return True
    except Exception as e:
        ID['err'] = 'The saved phone address could not be restored (%s). A new address will be made.' % scrub(e)[:80]; say(ID['err']); shutil.rmtree(os.path.join(OT, 'default'), ignore_errors=True); return False
def id_save(why):
    """send the identity back when it is new or changed (first run, renewed certificate). Never the 'pending' state."""
    try:
        p = id_pack()
        if not p or p[1] == ID['sha']: return
        r = call({'op': 'idsave', 'b64': p[0], 'sha': p[1], 'why': why}, tries=2)
        if r.get('ok'): ID['sha'] = p[1]; ID['saved'] = True; say('phone address identity saved (%s)' % why)
        else: say('phone address identity NOT accepted:', r.get('why', 'unknown'))
    except Exception as e: say('phone address identity save error', type(e).__name__)
DESK = {'id': '', 'err': '', 'step': '', 'done': False}   # 9.0.6: step = the step RustDesk is on / failed at; done = thread finished (ok or not)
# 9.0.5: ALL apt work (RustDesk thread + Tailscale installer) goes through ONE lock and retries once with a fresh index. Before, the two ran apt at the
# same time: one `apt-get update` replaced the package lists under the other's install -> "Can't find a source to download version ..." for both.
APT_LOCK = 'flock -w 600 /tmp/fasilos-apt.lock'
def apt_run(inner, t=420):
    """run `inner` (a shell snippet that may call apt) under the shared lock; on failure refresh the index and try once more"""
    cmd = APT_LOCK + ' sh -c ' + shlex.quote(inner)
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=t, stdin=subprocess.DEVNULL, cwd='/tmp')
    if r.returncode:
        subprocess.run(APT_LOCK + ' sh -c ' + shlex.quote('sudo rm -rf /var/lib/apt/lists/*; sudo apt-get update -qq'), shell=True, capture_output=True, text=True, timeout=240, stdin=subprocess.DEVNULL, cwd='/tmp')
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=t, stdin=subprocess.DEVNULL, cwd='/tmp')
    return r
APT_OPTS = '-o DPkg::Lock::Timeout=300 -o Acquire::Retries=3'
def desk():
    """9.0.1: optional RustDesk on this Linux PC (headless: Xvfb + openbox + a terminal), so the owner can reach the whole PC. Password = the OpenCode password. UNVERIFIED on a real runner."""
    def sh(c, t=120): return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=t, stdin=subprocess.DEVNULL, cwd='/tmp')
    try:
        DESK['step'] = 'download'
        rel = json.load(urllib.request.urlopen(urllib.request.Request(GH_API + '/repos/rustdesk/rustdesk/releases/latest', headers={'User-Agent': 'fasilos-oc', 'Accept': 'application/vnd.github+json', **({'Authorization': 'Bearer ' + os.environ['GH_TOKEN']} if os.environ.get('GH_TOKEN') else {})}), timeout=30))
        a = next(x for x in rel['assets'] if re.search(r'x86_64\.deb$', x['name']))
        urllib.request.urlretrieve(a['browser_download_url'], '/tmp/rustdesk.deb')
        DESK['step'] = 'install'
        r = apt_run('sudo apt-get update -qq ' + APT_OPTS + ' && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --fix-missing ' + APT_OPTS + ' xvfb openbox xterm /tmp/rustdesk.deb', 500)
        if r.returncode: raise RuntimeError('RustDesk install failed (%s)' % tail(r))
        DESK['step'] = 'display'
        sh('nohup Xvfb :99 -ac -screen 0 1280x800x24 >/dev/null 2>&1 &'); time.sleep(2)
        sh('sudo -E env DISPLAY=:99 nohup openbox >/dev/null 2>&1 &'); sh('sudo -E env DISPLAY=:99 nohup xterm -geometry 120x35 >/dev/null 2>&1 &')
        sh('which firefox >/dev/null && sudo -E env DISPLAY=:99 nohup firefox --no-remote http://127.0.0.1:%d >/dev/null 2>&1 &' % PORT)
        DESK['step'] = 'service'
        sh('sudo systemctl start rustdesk')
        DESK['step'] = 'id'; rid = ''
        for i in range(40):
            time.sleep(3); rid = (sh('sudo rustdesk --get-id', 30).stdout or '').strip().split('\n')[-1].strip()
            if re.fullmatch(r'\d{6,}', rid): break
        if not re.fullmatch(r'\d{6,}', rid): raise RuntimeError('RustDesk service did not come up (no ID)')
        def set_pw():
            # 9.1.1: RustDesk exits 0 even when it refuses; only the text "Done!" means the password was stored.
            for i in range(5):
                pr = subprocess.run(['sudo', '-H', 'rustdesk', '--password', PW], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
                if pr.returncode == 0 and re.search(r'(?im)^Done!?\s*$', pr.stdout or ''): return
                time.sleep(3)
            raise RuntimeError('RustDesk did not accept the password (%s)' % tail(pr))
        def set_opts():
            for k, v in (('verification-method', 'use-permanent-password'), ('approve-mode', 'password')):
                sh('sudo -H rustdesk --option %s %s' % (k, v), 30)
        # 9.1.2: same order as the working Windows setup: the `--server` worker must be running BEFORE the password is set.
        # With no desktop login the Linux service never starts it, so it is started here.
        DESK['step'] = 'worker'
        sh('sudo -H env DISPLAY=:99 nohup rustdesk --server >/tmp/rd-server.log 2>&1 &')
        for i in range(20):
            time.sleep(2)
            if sh("pgrep -f 'rustdesk --server'", 10).returncode == 0: break
        else: raise RuntimeError('RustDesk worker did not start')
        time.sleep(5)
        sh('sudo -H rustdesk --option stop-service N', 30)
        DESK['step'] = 'password'; set_opts(); set_pw()
        DESK['step'] = 'client'
        # 9.1.1: -H (not -E): the screen client must use the SAME root config as the service. With -E it kept HOME=/home/runner, a second config with no password.
        sh('sudo -H env DISPLAY=:99 nohup rustdesk >/dev/null 2>&1 &'); time.sleep(5)
        DESK['step'] = 'password'; set_opts(); set_pw()
        DESK['id'] = rid; DESK['step'] = ''; say('RustDesk ready')
    except Exception as e: DESK['err'] = ('[%s] ' % DESK['step'] if DESK['step'] else '') + scrub(e)[:200]; say('RustDesk did not work at step', DESK['step'] or '?', type(e).__name__)
    finally: DESK['done'] = True
DT = None
if CFG.get('desk'): DT = threading.Thread(target=desk, daemon=True); DT.start()
ADDR = ''; ADDR_ERR = ''; VIA = ''; REMOTE_T = time.time(); TS_ERR = ''
def tail(r):
    """real error text of a command: urls and secrets removed, short. Goes to the Worker only (never printed: the log is public)."""
    raw = scrub(re.sub(r'https?://\S+', '<url>', (r.stderr or '') + '\n' + (r.stdout or '')))
    errs = [l.strip() for l in raw.split('\n') if re.search(r'(^E:|error|failed|cannot|can.t|unable|denied|not found|lock)', l, re.I)]   # 9.0.5: the real error, not the last apt chatter
    o = ' | '.join(errs[:4]) if errs else raw.strip().replace('\n', ' | ')
    return o[:230] if errs else o[-170:]
TS_STATE = '/var/lib/tailscale/tailscaled.state'  # the file that IS the node's identity (its machine key). Same file restored = same device = same hostname, forever.
TS_STATE_MAX = 250000
def ts_pack():
    """Node state + HTTPS certificates (9.1.1), so a new session does not ask for a new certificate (weekly limit for one name)."""
    try:
        r = subprocess.run("sudo sh -c 'cd /var/lib/tailscale && tar -czf - tailscaled.state $(test -d certs && echo certs)'", shell=True, capture_output=True, timeout=20)
        if r.returncode or not r.stdout or len(r.stdout) > TS_STATE_MAX: return None
        b64 = base64.b64encode(r.stdout).decode()
        return b64, hashlib.sha256(b64.encode()).hexdigest()
    except Exception: return None
def ts_restore(b64):
    """Write the saved identity BEFORE tailscaled starts. Accepts the new archive and the old plain state file."""
    try:
        data = base64.b64decode(b64)
        if len(data) > TS_STATE_MAX: return False
        subprocess.run(['sudo', 'mkdir', '-p', '/var/lib/tailscale'], capture_output=True, timeout=15)
        cmd = ['sudo', 'tar', '-xzf', '-', '-C', '/var/lib/tailscale'] if data[:2] == b'\x1f\x8b' else ['sudo', 'tee', TS_STATE]
        p = subprocess.run(cmd, input=data, capture_output=True, timeout=15)
        subprocess.run(['sudo', 'chmod', '600', TS_STATE], capture_output=True, timeout=10)
        return p.returncode == 0
    except Exception: return False
def tailnet():
    """9.0.1: FIXED address. The runner joins the owner's Tailscale network as `fasilos-oc` and publishes the OpenCode server there.
    9.0.4: the node-state file (the node's actual identity) is restored BEFORE tailscaled first starts and saved back AFTER a successful join, so every
    session reconnects as the exact same Tailscale device instead of registering a new one -- this is what keeps the hostname/address fixed for good,
    independent of whether the auth key is ephemeral and independent of whether a previous session ended cleanly. UNVERIFIED on a real runner until the owner's run."""
    global ADDR, VIA, TS_ERR
    try:
        cl = TSK.startswith('tskey-client-')   # permanent OAuth client: needs a tag; ephemeral + pre-approved are asked for in the key itself
        env = dict(os.environ, TSK=TSK + ('?ephemeral=true&preauthorized=true' if cl and '?' not in TSK else ''))
        if not shutil.which('tailscale'):
            r = apt_run('curl -fsSL https://tailscale.com/install.sh | sudo sh', 400)
            if r.returncode: raise RuntimeError('Tailscale install failed (%s)' % tail(r))
        subprocess.run(['sudo', 'systemctl', 'stop', 'tailscaled'], capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)  # make sure nothing has written a fresh state file yet
        ts_restored = False
        if TSS:
            try:
                if hashlib.sha256(str(TSS.get('b64')).encode()).hexdigest() == TSS.get('sha'): ts_restored = ts_restore(TSS['b64'])
            except Exception: pass
        subprocess.run(['sudo', 'systemctl', 'start', 'tailscaled'], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        up = None
        for i in range(10):
            up = subprocess.run(['sudo', 'tailscale', 'version'], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
            if up.returncode == 0 and 'daemon' not in (up.stderr or '').lower(): break
            if i == 3: subprocess.Popen('sudo nohup tailscaled >/dev/null 2>&1 &', shell=True)
            time.sleep(2)
        r = subprocess.run('sudo -E tailscale up --auth-key="$TSK" --hostname=fasilos-oc ' + ('--advertise-tags=tag:fasilos-oc ' if cl else '') + '--accept-dns=false --accept-routes=false --timeout=60s', shell=True, env=env, capture_output=True, text=True, timeout=90, stdin=subprocess.DEVNULL)
        if r.returncode: raise RuntimeError('Tailscale could not join (%s)' % tail(r))
        j = json.loads(subprocess.run(['sudo', 'tailscale', 'status', '--json'], capture_output=True, text=True, timeout=30).stdout or '{}')
        dns = str((j.get('Self') or {}).get('DNSName') or '').rstrip('.')
        if not dns: raise RuntimeError('Tailscale joined but gave no name')
        url = ''; last = ''
        def ts(args, t=30):
            try: return subprocess.run(['sudo', 'tailscale'] + args, capture_output=True, text=True, timeout=t, stdin=subprocess.DEVNULL)
            except subprocess.TimeoutExpired: return subprocess.CompletedProcess(args, 124, '', 'timed out')
        ts(['serve', 'reset'])   # drop rules restored with the old state
        c = ts(['cert', '--cert-file', '/tmp/ts.crt', '--key-file', '/tmp/ts.key', dns], 100)
        if c.returncode == 0:
            r = ts(['serve', '--bg', '--https=443', 'http://127.0.0.1:%d' % PORT])
            if r.returncode == 0: url = 'https://%s/' % dns
            else: last = tail(r)
        else: last = tail(c)
        if not url:   # no certificate: plain TCP forward on the private tailnet address (the tailnet itself is encrypted)
            ip = next((x for x in ((j.get('Self') or {}).get('TailscaleIPs') or []) if '.' in x), '')
            r = ts(['serve', '--bg', '--tcp=%d' % PORT, 'tcp://127.0.0.1:%d' % PORT])
            if ip and r.returncode == 0:
                url = 'http://%s:%d/' % (ip, PORT); ID['err'] = ('HTTPS certificate not available (%s). Using the backup address.' % scrub(last))[:250]
            else: last = tail(r)
        subprocess.run(['sudo', 'rm', '-f', '/tmp/ts.crt', '/tmp/ts.key'], capture_output=True, timeout=10)
        if not url: raise RuntimeError('Tailscale could not publish the server (%s)' % last)
        ADDR = url; VIA = 'tailscale'; mask(ADDR)
        if dns.split('.')[0] != 'fasilos-oc':
            ID['err'] = ID['err'] or ('The name fasilos-oc was still taken by an old session, so this one is %s. Remove old fasilos-oc machines in the Tailscale admin page%s.' % (dns.split('.')[0], '' if ts_restored else ' (the saved device identity could not be restored, so this run registered as a new device -- see above)'))
        p = ts_pack()  # 9.0.4: send the (possibly just-renewed) node-state back so the NEXT session restores this exact device again
        if p:
            try: call({'op': 'tssave', 'b64': p[0], 'sha': p[1]}, tries=2)
            except Exception: pass
        say('fixed address ready (Tailscale)', '(same device restored)' if ts_restored else '(new device registered)')
    except Exception as e:
        TS_ERR = scrub(e)[:230]; say('Tailscale did not work:', type(e).__name__)
def remote():
    global ADDR, ADDR_ERR
    t = REMOTE_T
    if CFG.get('id', True): ID['restored'] = id_restore()
    try:
        r = subprocess.run([BIN, '--server', LOCAL, 'pair', '--remote', '--yes'], cwd=WS, env=senv, capture_output=True, text=True, timeout=(45 if ID['restored'] else 150), stdin=subprocess.DEVNULL)
        m = re.search(r'https://[^\s"\'<>]+', (r.stdout or '') + '\n' + (r.stderr or ''))
        if m: ADDR = m.group(0); mask(ADDR)
        else: ADDR_ERR = 'OpenCode gave no remote address (exit %s): %s' % (r.returncode, tail(r))
    except Exception as e: ADDR_ERR = 'asking OpenCode for a remote address failed (%s)' % type(e).__name__
    if ADDR and CFG.get('id', True): id_save('start')
    stage('remote', t)
if TSK:
    tailnet(); stage('remote', REMOTE_T)
if not ADDR and CFG.get('remote', True): remote()
if not ADDR and TS_ERR: ADDR_ERR = ('Fixed address (Tailscale): ' + TS_ERR + ' | ' + ADDR_ERR)[:290]

# ---------- 6. ready ----------
# BUGFIX 9.0.4: this used to be `if DT: DT.join(420)` -- it blocked the whole session (OpenCode
# included) from ever being reported "ready" until RustDesk finished installing (apt-get update +
# install + the 3s*20 ID poll), up to 7 extra minutes. OpenCode's own readiness must never wait on
# RustDesk: report OpenCode as soon as it and the tailnet/remote step are done, and report RustDesk
# separately (op 'rdready') the moment its thread actually finishes, whenever that is.
left = int(SOFT - (time.time() - T0))
try: ver = subprocess.run([BIN, '--version'], capture_output=True, text=True, timeout=20).stdout.strip()[:40]
except Exception: ver = ''
TIMES['total'] = round(time.time() - T0, 1)
r = call({'op': 'ready', 'left': left, 't': TIMES, 'ver': ver, 'addr': ADDR, 'addrErr': ADDR_ERR, 'via': VIA, 'rdId': DESK['id'], 'rdErr': DESK['err'], 'idRestored': ID['restored'], 'idErr': ID['err'], 'port': PORT, 'restore': scrub(RES['txt'])[:300]})
if r.get('stop'): STOP.update(now=True, why='worker')
say('READY in', TIMES['total'], 's (server', TIMES.get('server'), 's, restore', TIMES.get('restore'), 's)')
if DT:
    def desk_report():
        DT.join()   # 9.0.6: no time cap any more (it gave up silently after 420 s, so the window never learned the result). The job's own limit still ends it.
        for i in range(4):
            try: call({'op': 'rdready', 'rdId': DESK['id'], 'rdErr': DESK['err'], 'step': DESK['step']}, tries=3); break
            except Exception: time.sleep(5)
    threading.Thread(target=desk_report, daemon=True).start()

# ---------- 7. loop: order file, autosave, final save ----------
ORDER = {'save': 0, 'stop': False}; LAST = {'order': 0, 'hist': 0, 'push': time.time(), 'full': time.time(), 'report': 0, 'note': '', 'saved': 0}
def read_order():
    repo = os.environ.get('GITHUB_REPOSITORY'); tok = os.environ.get('GH_TOKEN')
    if not repo or not tok: return None
    try:
        rq = urllib.request.Request('%s/repos/%s/contents/fasilos/oc-cmd.json?ref=%s' % (GH_API, repo, os.environ.get('GITHUB_REF_NAME', 'main')), headers={'Authorization': 'Bearer ' + tok, 'Accept': 'application/vnd.github.raw+json', 'User-Agent': 'fasilos-oc'})
        j = json.loads(urllib.request.urlopen(rq, timeout=30).read().decode())
        return j if j.get('sid') == SID else None
    except Exception: return None
def save(why):
    """history cycle + workspace sync. Returns True when GPR is up to date."""
    ok, txt = ocsync.sync_all(why)
    LAST['note'] = txt[:300]; LAST['push'] = LAST['full'] = time.time()
    if re.search(r'pushed \d+ file', txt): LAST['saved'] = int(time.time())
    return ok
def report(force=False):
    if LAST['saved'] and (force or time.time() - LAST['report'] > REPORT_EVERY) and LAST['saved'] > LAST['report']:
        try: call({'op': 'saved', 'at': LAST['saved'], 'note': scrub(LAST['note'])}, tries=1); LAST['report'] = time.time()
        except Exception: pass
def final(why):
    say('final save (%s)' % why)
    err = ''
    for i in range(3):
        try:
            ocsync.export_all()
            if save('stop'): err = ''; break
            err = 'GPR storage did not accept the last save'
        except Exception as e: err = 'final save error (%s)' % type(e).__name__
        time.sleep(0.5 if os.environ.get('FASIL_TICK') else 5)
    if VIA == 'tailscale':
        # 9.0.4: `tailscale logout` used to run here -- it signs the node's credentials out, which is exactly what threw away the
        # restorable identity and forced the NEXT session to register as a new device (the real cause of fasilos-oc-1, -2, ...).
        # `tailscale down` just takes the interface offline; the saved node-state (sent back above, in tailnet()) stays valid.
        try: subprocess.run(['sudo', 'tailscale', 'down'], capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
        except Exception: pass
    if ADDR and VIA != 'tailscale' and CFG.get('id', True): id_save('end')      # the certificate may have been renewed during the session
    try:
        if SRV['p'] and SRV['p'].poll() is None: os.killpg(SRV['p'].pid, signal.SIGTERM)
    except Exception: pass
    return err
why = ''
while True:
    now = time.time()
    if STOP['now']: why = STOP['why'] or 'stop'; break
    if now - T0 >= SOFT: why = 'time'; break
    if SRV['p'].poll() is not None: why = 'server'; break
    if now - LAST['order'] >= ORDER_EVERY:
        LAST['order'] = now; o = read_order()
        if o:
            if o.get('stop'): why = 'stop'; break
            if int(o.get('save') or 0) > ORDER['save']:
                ORDER['save'] = int(o['save']); save('auto'); report(True)
    if now - LAST['hist'] >= HIST_EVERY:
        LAST['hist'] = now
        try: ocsync.hist_cycle({})
        except Exception as e: say('chat sync error', type(e).__name__)
    try: d = ocsync.dirty()
    except Exception: d = None
    if (d and now - LAST['push'] >= SAVE_EVERY) or now - LAST['full'] >= FULL_EVERY:
        try: save('auto')
        except Exception as e: say('save error', type(e).__name__)
        report()
    time.sleep(TICK)
err = final(why) if why != 'server' else final('server stopped')
if why == 'server': err = err or 'the OpenCode server stopped by itself'
report(True)
try: call({'op': 'bye', 'why': why, 'error': scrub(err)[:300], 'note': scrub(LAST['note'])[:300]}, tries=3)
except Exception: pass
say('bye', why)
