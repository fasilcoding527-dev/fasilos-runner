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
def netprobe(mode='quick', cancel=None):  # Speed test engine v2 (5.2.0). Runs only when the owner clicks. FASIL_SPEED_URL = Cloudflare-style test server (used by tests; disables the fallbacks).
    # Why v2: v1 never checked the HTTP status (an error page counted as "0.01 Mbps"), stopped at a byte cap a fast link reaches during warm-up, and ran every stream as a thread of one Python process.
    # v2: servers are checked first (status + real bytes), data is counted only from 200/206 answers, the test runs for a fixed TIME (warm-up excluded), the streams run in separate worker processes.
    import threading, http.client, statistics, re, urllib.parse, subprocess, sys
    import json as _json
    full = (mode == 'full'); warm, win = (2.5, 8.0) if full else (2.0, 4.0); BK = 0.25; HARDCAP = 20e9
    stop = cancel or threading.Event(); out = {'mode': 'full' if full else 'quick', 'ping': None, 'jit': None, 'down': None, 'dpk': None, 'up': None, 'upk': None, 'bytes': 0, 'ms': 0, 'srv': '', 'at': int(time.time()), 'derr': '', 'uerr': ''}; t0 = time.time()
    UA = {'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36', 'Accept': '*/*', 'Accept-Encoding': 'identity'}
    CFH = dict(UA, Referer='https://speed.cloudflare.com/', Origin='https://speed.cloudflare.com')
    env = os.environ.get('FASIL_SPEED_URL'); CF = env or 'https://speed.cloudflare.com'
    DOWN = [('cf', CF)] + ([] if env else [('file', 'https://cachefly.cachefly.net/100mb.test'), ('file', 'https://speed.hetzner.de/1GB.bin'), ('file', 'https://proof.ovh.net/files/1Gb.dat'), ('file', 'http://speedtest.tele2.net/1GB.zip')])
    UP = [('cf', CF)] + ([] if env else [('post', 'http://speedtest.tele2.net/upload.php')])
    def conn(u, tmo=6):
        if u.scheme == 'https': return http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=tmo)
        return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=tmo)
    def pq(u): return (u.path or '/') + ('?' + u.query if u.query else '')
    def why(e): return (str(e) or type(e).__name__)[:50]
    def probe(kind, base, up):  # -> (label, error): one small real transfer, status must be 200/206 and the bytes must arrive
        u = urllib.parse.urlsplit(base); c = None
        try:
            c = conn(u, 4); n = 0
            if up:
                c.request('POST', '/__up' if kind == 'cf' else pq(u), body=b'0' * 65536, headers=dict(CFH if kind == 'cf' else UA, **{'Content-Type': 'application/octet-stream'})); r = c.getresponse(); r.read()
                return (u.hostname, None) if 200 <= r.status < 300 else (None, 'HTTP %d' % r.status)
            if kind == 'cf': c.request('GET', '/__down?bytes=25000000', headers=CFH)
            else: c.request('GET', pq(u), headers=dict(UA, Range='bytes=0-999999'))
            r = c.getresponse()
            if r.status not in (200, 206): return None, 'HTTP %d' % r.status
            lab = ''
            if kind == 'cf':
                colo = r.getheader('cf-meta-colo') or ''; city = r.getheader('cf-meta-city') or ''; lab = (city + (' (' + colo + ')' if colo else '')).strip()
            while n < 1000000:
                b = r.read(65536)
                if not b: break
                n += len(b)
            if n < 900000: return None, 'short reply (%d bytes)' % n
            return (re.sub(r'[^A-Za-z0-9 ,.()-]', '', lab or u.hostname)[:40], None)
        except Exception as e: return None, why(e)
        finally:
            try: c.close()
            except Exception: pass
    def pick(cands, up):
        errs = []; end = time.time() + 9
        for kind, base in cands:
            if stop.is_set() or time.time() > end: break
            lab, e = probe(kind, base, up)
            if lab: return (kind, base, lab), ''
            errs.append('%s: %s' % (urllib.parse.urlsplit(base).hostname, e))
        return None, ('; '.join(errs) or 'no server answered')[:120]
    def latency(kind, base):
        u = urllib.parse.urlsplit(base); ts = []
        try:
            c = conn(u, 5)
            for i in range(11):
                if stop.is_set(): break
                a = time.time()
                if kind == 'cf': c.request('GET', '/__down?bytes=0', headers=CFH)
                else: c.request('HEAD', pq(u), headers=UA)
                r = c.getresponse(); r.read(); dt = (time.time() - a) * 1000
                if i: ts.append(dt)
            c.close()
        except Exception: pass
        if not ts:
            for _ in range(3):
                try: a = time.time(); socket.create_connection((u.hostname, u.port or (443 if u.scheme == 'https' else 80)), 2).close(); ts.append((time.time() - a) * 1000)
                except OSError: pass
        if ts: out['ping'] = round(statistics.median(ts), 1); out['jit'] = round(sum(abs(ts[i] - ts[i - 1]) for i in range(1, len(ts))) / max(1, len(ts) - 1), 1) if len(ts) > 1 else 0.0
    WSRC = r'''
import sys, json, time, threading, http.client, urllib.parse
C = json.loads(sys.argv[1]); u = urllib.parse.urlsplit(C['url']); T0 = C['t0']; BK = C['bk']; NB = C['nb']; END = T0 + C['dur']; up = C['dir'] == 'up'; kind = C['kind']; hd = C['hd']; NT = C['nt']
res = {'b': [0] * NB, 'err': '', 'n': 0}; lk = threading.Lock(); tcap = C['cap'] / NT
def mk():
    if u.scheme == 'https': return http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=8)
    return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=8)
def note(e):
    with lk:
        if not res['err']: res['err'] = e
def th():
    mb = [0] * NB; tot = [0]; bad = 0; c = None; big = memoryview(b'0' * 4194304); size = 65536; path = u.path or '/'
    if u.query: path += '?' + u.query
    def add(n):
        i = int((time.time() - T0) / BK)
        if 0 <= i < NB: mb[i] += n
        tot[0] += n
    try:
        while time.time() < END and tot[0] < tcap and bad < 5:
            try:
                if c is None: c = mk()
                if up:
                    ta = time.time(); c.request('POST', '/__up' if kind == 'cf' else path, body=big[:size], headers=dict(hd, **{'Content-Type': 'application/octet-stream'})); r = c.getresponse(); r.read()
                    if not 200 <= r.status < 300: raise RuntimeError('HTTP %d' % r.status)
                    add(size); bad = 0; dt = max(time.time() - ta, 0.001); size = int(min(4194304, max(32768, size / dt * 0.25)) // 4096 * 4096); continue   # body size follows the speed: about 0.25 s per request, so the counting stays fine-grained on slow links and cheap on fast ones
                c.request('GET', '/__down?bytes=25000000' if kind == 'cf' else path, headers=hd); r = c.getresponse()
                if r.status not in (200, 206): r.read(2000); raise RuntimeError('HTTP %d' % r.status)
                rd = getattr(r, 'read1', None) or r.read; got = 0
                while time.time() < END and tot[0] < tcap:
                    b = rd(262144)
                    if not b: break
                    add(len(b)); got += len(b)
                if got: bad = 0
                else: raise RuntimeError('empty reply')
                if r.will_close: c.close(); c = None
            except Exception as e:
                note((str(e) or type(e).__name__)[:50]); bad += 1
                try: c.close()
                except Exception: pass
                c = None; time.sleep(0.3)
    finally:
        with lk:
            for i in range(NB): res['b'][i] += mb[i]
            res['n'] += tot[0]
ts = [threading.Thread(target=th, daemon=True) for _ in range(NT)]
for t in ts: t.start()
for t in ts: t.join()
print(json.dumps(res))
'''
    def phase(dirn, sel, nproc, nthr):  # -> (mean Mbps over the measuring window, peak 1 s Mbps, bytes, error)
        kind, base, lab = sel; nb = int((warm + win) / BK) + 8; hd = CFH if kind == 'cf' else UA; T0 = time.time()
        cfg = _json.dumps({'url': base, 'kind': kind, 'dir': dirn, 't0': T0, 'bk': BK, 'nb': nb, 'dur': warm + win, 'hd': hd, 'nt': nthr, 'cap': HARDCAP / nproc})
        ps = []
        try:
            for _ in range(nproc): ps.append(subprocess.Popen([sys.executable, '-I', '-c', WSRC, cfg], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True))
        except Exception as e: return None, None, 0, why(e)
        dl = T0 + warm + win + 12
        while time.time() < dl and not stop.is_set() and any(p.poll() is None for p in ps): time.sleep(0.05)
        for p in ps:
            if p.poll() is None: p.kill()
        B = [0] * nb; total = 0; err = ''
        for p in ps:
            try:
                o = p.communicate(timeout=3)[0]; r = _json.loads(o.strip().splitlines()[-1]); total += r['n']; err = err or r['err']
                for i, x in enumerate(r['b'][:nb]): B[i] += x
            except Exception: err = err or 'worker did not finish'
        w0 = int(warm / BK); w1 = w0 + int(win / BK); seg = B[w0:w1]
        if total < 200000 or not sum(seg): return None, None, total, err or 'no data received'
        pk = max(sum(B[i:i + 4]) for i in range(w0, w1 - 3)) * 8 / 1e6
        return round(sum(seg) * 8 / (len(seg) * BK) / 1e6, 2), round(pk, 2), total, err
    sd, out['derr'] = pick(DOWN, False)
    if sd: out['srv'] = sd[2]; latency(sd[0], sd[1]); out['derr'] = ''
    else: latency('cf', CF)
    if sd and not stop.is_set():
        out['down'], out['dpk'], n1, e = phase('down', sd, 4, 4); out['bytes'] += n1
        if out['down'] is None: out['derr'] = ('%s: %s' % (sd[2] or 'server', e))[:120]
    su = None
    if not stop.is_set():
        su, out['uerr'] = pick(UP, True)
        if su:
            if not out['srv']: out['srv'] = su[2]
            out['up'], out['upk'], n2, e = phase('up', su, 3, 4); out['bytes'] += n2
            if out['up'] is None: out['uerr'] = ('%s: %s' % (su[2] or 'server', e))[:120]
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
