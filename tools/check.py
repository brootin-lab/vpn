#!/usr/bin/env python3
"""Finds the servers that really pass traffic now.  sudo check.py <pool.json> <list.csv> [more lists]   Linux only, needs openvpn and curl.
The site hands out a different part of its list each time, so the pool remembers servers between runs. Its `log` has one letter for each check, newest last: w works, x not."""
import json, os, re, socket, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from make import servers, profile

def reach(s):
    if s['proto'] != 'tcp': return True # Nothing answers a knock on UDP, so the engine itself finds out.
    try: socket.create_connection((s['ip'], s['port']), 4).close(); return True
    except OSError: return False

def one(job):
    """Runs in its own policy routing table, so several servers are tested side by side and the machine's own internet stays as it is."""
    n, s = job; dev = 'zt%d' % n; table = str(1000 + n)
    f = tempfile.NamedTemporaryFile('w', suffix='.ovpn'); f.write(re.sub('(?m)^setenv.*\n', '', profile('x', [s]))); f.flush()
    out = tempfile.NamedTemporaryFile('w'); seen = lambda: open(out.name, errors='replace').read()
    p = subprocess.Popen(['openvpn', '--config', f.name, '--dev', dev, '--dev-type', 'tun', '--route-nopull', '--connect-retry-max', '1', '--auth-retry', 'none'], stdout=out, stderr=subprocess.STDOUT)
    r = dict(s, state='silent')
    try:
        end = time.time() + 25; log = ''; me = None
        while time.time() < end and p.poll() is None:
            log = seen()
            if 'Initialization Sequence Completed' in log: me = re.search(r'ifconfig (\d+\.\d+\.\d+\.\d+)', log); break
            time.sleep(.2)
        log = seen()
        if 'AUTH_FAILED' in log: r['state'] = 'refused'; return r
        if not me: r['why'] = log.strip().split('\n')[-1][-120:]; return r
        r['state'] = 'empty'; ip = me[1]
        subprocess.run(['ip', 'route', 'add', 'default', 'dev', dev, 'table', table], check=True); subprocess.run(['ip', 'rule', 'add', 'from', ip, 'table', table], check=True)
        get = lambda url, out, t: subprocess.run(['curl', '-4', '-s', '-r', '0-4999999', '--interface', ip, '-m', str(t), '-o', out, '-w', '%{http_code} %{speed_download}', url], capture_output=True, text=True).stdout.split()
        try:
            a = get('https://www.google.com/generate_204', '/dev/null', 12)
            if a and a[0] == '204':
                r['state'] = 'works'; r['mbps'] = 0; r['speed'] = ''
                # The first site turns some addresses away, so another one gives the speed then.
                for url in ('https://speed.cloudflare.com/__down?bytes=5000000', 'https://dl.google.com/android/repository/platform-tools_r35.0.2-linux.zip'):
                    b = get(url, '/dev/null', 12); r['speed'] += '/' + (b[0] if b else '-')
                    if len(b) > 1 and b[0] in ('200', '206'): r['mbps'] = round(float(b[1]) * 8 / 1e6, 1); break
        finally: subprocess.run(['ip', 'rule', 'del', 'from', ip, 'table', table])
        return r
    finally:
        p.terminate()
        try: p.wait(5)
        except subprocess.TimeoutExpired: p.kill()

if __name__ == '__main__':
    pool = json.load(open(sys.argv[1])) if os.path.exists(sys.argv[1]) else {}; key = lambda s: '%s:%d' % (s['ip'], s['port'])
    all_ = {key(s): s for s in [*pool.values(), *(s for f in sys.argv[2:] for s in servers(f))]}; todo = list(all_.values())
    with ThreadPoolExecutor(40) as x: up = [s for s, ok in zip(todo, x.map(reach, todo)) if ok]
    print(len(up), 'of', len(todo), 'are worth a try')
    with ThreadPoolExecutor(24) as x: done = {key(r): r for r in x.map(one, enumerate(up))}
    for k, s in all_.items():
        r = done.get(k, {}); ok = r.get('state') == 'works'; old = pool.get(k, {})
        if not ok and 'w' not in old.get('log', '')[-5:]: pool.pop(k, None); continue
        pool[k] = dict({f: s[f] for f in ('ip', 'port', 'proto', 'cc')}, mbps=r['mbps'] if ok else old['mbps'], log=(old.get('log', '') + 'wx'[not ok])[-12:])
    for k, r in sorted(done.items(), key=lambda i: (i[1]['state'] != 'works', -i[1].get('mbps', 0))): print(r['state'].ljust(8), r['cc'], k, r.get('mbps', ''), pool.get(k, {}).get('log', ''), r.get('speed', ''))
    json.dump(pool, open(sys.argv[1], 'w'), indent=1)
