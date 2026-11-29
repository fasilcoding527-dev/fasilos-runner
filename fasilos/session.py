import os, pty, ssl, socket, select, json, time, struct, fcntl, termios, signal, base64, hmac, hashlib, urllib.request, urllib.parse
URL = os.environ.pop('FASIL_URL').rstrip('/'); KEY = os.environ.pop('FASIL_KEY'); SID = os.environ['SID']
TOK = hmac.new(KEY.encode(), SID.encode(), hashlib.sha256).hexdigest(); del KEY
OUT = os.path.expanduser('~/output'); END = time.time() + 5.5 * 3600
def frame(d, op):
    n = len(d); m = os.urandom(4)
    h = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else bytes([0xfe]) + n.to_bytes(2, 'big') if n < 65536 else bytes([0xff]) + n.to_bytes(8, 'big'))
    return h + m + bytes(b ^ m[i % 4] for i, b in enumerate(d))
def parse(buf):
    while len(buf) >= 2:
        n = buf[1] & 127; at = 2
        if n >= 126:
            w = 2 if n == 126 else 8
            if len(buf) < 2 + w: return
            n = int.from_bytes(buf[2:2 + w], 'big'); at = 2 + w
        if len(buf) < at + n: return
        op, d = buf[0] & 15, bytes(buf[at:at + n]); del buf[:at + n]; yield op, d
def netprobe(mode='quick', cancel=None):  # Phase 10: real speed test against speed.cloudflare.com (env FASIL_SPEED_URL overrides, used by tests). Runs only when the owner clicks.
    import threading, http.client, statistics, re, urllib.parse
    base = os.environ.get('FASIL_SPEED_URL') or 'https://speed.cloudflare.com'; u = urllib.parse.urlsplit(base); full = (mode == 'full')
    P = dict(warm=2.0, win=6, dcap=150e6, ucap=60e6) if full else dict(warm=1.0, win=2, dcap=40e6, ucap=15e6)
    stop = cancel or threading.Event(); out = {'mode': 'full' if full else 'quick', 'ping': None, 'jit': None, 'down': None, 'dpk': None, 'up': None, 'upk': None, 'bytes': 0, 'ms': 0, 'srv': '', 'at': int(time.time())}; t0 = time.time()
    def conn():
        if u.scheme == 'https': return http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=6)
        return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=6)
    H = {'User-Agent': 'fasilos-net'}
    try:  # 1. latency: one warm-up + 8 small requests on one connection (median + jitter)
        c = conn(); ts = []
        for i in range(9):
            if stop.is_set(): break
            a = time.time(); c.request('GET', '/__down?bytes=0', headers=H); r = c.getresponse(); r.read(); dt = (time.time() - a) * 1000
            if i == 0:
                colo = r.getheader('cf-meta-colo') or ''; city = r.getheader('cf-meta-city') or ''
                out['srv'] = re.sub(r'[^A-Za-z0-9 ,.-]', '', (city + (' (' + colo + ')' if colo else '')) or u.hostname)[:40]
            else: ts.append(dt)
        c.close()
        if ts: out['ping'] = round(statistics.median(ts), 1); out['jit'] = round(sum(abs(ts[i] - ts[i - 1]) for i in range(1, len(ts))) / max(1, len(ts) - 1), 1)
    except Exception: pass
    if out['ping'] is None and not stop.is_set():  # fall back to TCP connect time
        t = []
        for _ in range(3):
            try: a = time.time(); socket.create_connection((u.hostname, u.port or (443 if u.scheme == 'https' else 80)), 2).close(); t.append((time.time() - a) * 1000)
            except OSError: pass
        if t: out['ping'] = round(statistics.median(t), 1)
    def phase(worker, nthreads, cap):  # returns (median Mbps over 1 s windows, peak Mbps, total bytes)
        ev = []; lk = threading.Lock(); tot = [0]; end = time.time() + P['warm'] + P['win']; st = time.time(); off = st + P['warm']
        def add(n):
            with lk: ev.append((time.time(), n)); tot[0] += n
        def th():
            try: worker(add, lambda: stop.is_set() or time.time() >= end or tot[0] >= cap)
            except Exception: pass
        ts = [threading.Thread(target=th, daemon=True) for _ in range(nthreads)]
        for t in ts: t.start()
        while time.time() < end + 0.3 and not stop.is_set():
            time.sleep(0.1)
            if tot[0] >= cap: break
            if not any(x.is_alive() for x in ts): break
            if full and time.time() > off + 3:  # slow link: enough information after 3 counted seconds
                b = sum(n for (tm, n) in ev if off <= tm <= off + 3)
                if b * 8 / 3 / 1e6 < 2: break
        stop_t = time.time(); end = 0  # tells the workers to leave
        for t in ts: t.join(2)
        ws = []; lim = min(stop_t, off + P['win'])
        k = 0
        while off + (k + 1) <= lim + 0.05 and k < P['win']:
            ws.append(sum(n for (tm, n) in ev if off + k <= tm < off + k + 1) * 8 / 1e6); k += 1
        if not ws and lim > off + 0.4: ws.append(sum(n for (tm, n) in ev if off <= tm <= lim) * 8 / 1e6 / (lim - off))
        if not ws or not tot[0]: return None, None, tot[0]
        return round(statistics.median(ws), 2), round(max(ws), 2), tot[0]
    def dl(add, done):  # 2. download: parallel streams
        c = conn()
        while not done():
            c.request('GET', '/__down?bytes=25000000', headers=H); r = c.getresponse()
            while not done():
                b = r.read(65536)
                if not b: break
                add(len(b))
            if not r.isclosed(): c.close(); c = conn()
        c.close()
    blk = b'0' * 131072
    def ul(add, done):  # 3. upload: parallel keep-alive POSTs, counted when the server answered
        c = conn()
        while not done():
            c.request('POST', '/__up', body=blk, headers=dict(H, **{'Content-Type': 'application/octet-stream'})); r = c.getresponse(); r.read(); add(len(blk))
        c.close()
    if not stop.is_set():
        try: out['down'], out['dpk'], n1 = phase(dl, 4, P['dcap']); out['bytes'] += n1
        except Exception: pass
    if not stop.is_set():
        try: out['up'], out['upk'], n2 = phase(ul, 3, P['ucap']); out['bytes'] += n2
        except Exception: pass
    out['ms'] = round((time.time() - t0) * 1000); out['cancelled'] = bool(stop.is_set())
    return out
RC = os.path.expanduser('~/.fasilrc')
open(RC, 'w').write('[ -f /etc/profile ] && . /etc/profile\n[ -f ~/.bashrc ] && . ~/.bashrc\nPS1="\\[\\e[1;32m\\]fasil@terminal\\[\\e[0m\\]:\\[\\e[1;34m\\]\\w\\[\\e[0m\\]\\$ "\n')
def shell():
    u = urllib.parse.urlsplit(URL); s = socket.create_connection((u.hostname, u.port or (443 if u.scheme == 'https' else 80)), 20)
    if u.scheme == 'https': s = ssl.create_default_context().wrap_socket(s, server_hostname=u.hostname)
    s.sendall(('GET /agent/term?sid=%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nAuthorization: Bearer %s\r\nUser-Agent: fasilos-session\r\n\r\n' % (SID, u.netloc, base64.b64encode(os.urandom(16)).decode(), TOK)).encode())
    buf = bytearray()
    while b'\r\n\r\n' not in buf:
        d = s.recv(4096)
        if not d: raise SystemExit('closed')
        buf += d
    head, rest = bytes(buf).split(b'\r\n\r\n', 1); buf = bytearray(rest)
    if b' 101 ' not in head.split(b'\r\n')[0]: raise SystemExit('refused')
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(OUT); os.environ['TERM'] = 'xterm-256color'; os.execvp('bash', ['bash', '--rcfile', RC, '-i'])
    SOCK.append(s); ping = time.time()
    try:
        while time.time() < END:
            for op, d in parse(buf):
                if op == 8: return
                if op == 9: s.sendall(frame(d, 10))
                if op == 1:
                    m = json.loads(d)
                    if 'i' in m:
                        b = m['i'].encode()
                        while b: b = b[os.write(fd, b):]
                    if 'r' in m: fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', int(m['r'][1]), int(m['r'][0]), 0, 0))
                    if m.get('net'): r = netprobe('full' if m.get('mode') == 'full' else 'quick'); r = dict({'net': str(m['net'])[:20]}, **r); s.sendall(frame(json.dumps(r).encode(), 1))
            p = getattr(s, 'pending', lambda: 0)()
            r = select.select([s, fd], [], [], 0 if p else 10)[0]
            if p or s in r:
                d = s.recv(65536)
                if not d: return
                buf += d
            if fd in r:
                time.sleep(0.03); d = os.read(fd, 32768)
                if not d: return
                s.sendall(frame(d, 2))
            if time.time() - ping > 50: s.sendall(frame(b'', 9)); ping = time.time()
    except OSError: pass
    finally:
        try: os.killpg(pid, signal.SIGKILL)
        except OSError: pass
SKIP = {'node_modules', '__pycache__', 'venv', 'env', 'site-packages'}
MAX_FILE, MAX_TOTAL, MAX_N = 99 * 1000 * 1000, 500 * 1000 * 1000, 500
def retry(fn, waits=(3, 10, 30)):  # 4.6.0 P6: survive a short Worker outage or rate limit before giving up
    for w in waits:
        try: return fn()
        except Exception: time.sleep(w)
    return fn()
def post(route, data, size):
    q = urllib.parse.urlencode({'sid': SID})
    h = {'Authorization': 'Bearer ' + TOK, 'User-Agent': 'fasilos-session', 'Content-Length': str(size), 'Content-Type': 'application/octet-stream'}
    return json.load(urllib.request.urlopen(urllib.request.Request(URL + route + '?' + q, data=data, method='POST', headers=h), timeout=300))
def upload():
    done = []; skipped = []; total = 0
    for root, dirs, files in os.walk(OUT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not d.startswith('.'))
        for f in sorted(files):
            p = os.path.join(root, f); rel = os.path.relpath(p, OUT)
            if f.startswith('.') or os.path.islink(p) or not os.path.isfile(p): continue
            try:
                n = os.path.getsize(p)
                if n > MAX_FILE or total + n > MAX_TOTAL or len(done) >= MAX_N: skipped.append(rel); continue
                def up(p=p, n=n):
                    with open(p, 'rb') as fh: return post('/agent/out', fh, n)['sha']
                done.append({'path': rel, 'sha': retry(up)})
                total += n
            except Exception: skipped.append(rel)
    if not done and not skipped: return None
    body = json.dumps({'files': done, 'skipped': skipped}).encode()
    try: r = retry(lambda: post('/agent/commit', body, len(body)))
    except Exception: return 'Saving the output FAILED.'
    return 'Saved %d file(s) to %s%s' % (len(done), r['dir'], ', skipped %d (see SKIPPED.txt)' % len(skipped) if skipped else '')
os.makedirs(OUT, exist_ok=True)
SOCK = []
try: shell()
finally:
    msg = upload()
    for s in SOCK:
        try:
            if msg: s.sendall(frame(('\r\n' + msg + '\r\n').encode(), 2))
            s.close()
        except OSError: pass
