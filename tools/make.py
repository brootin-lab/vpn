#!/usr/bin/env python3
"""Writes .ovpn files for the free OpenVPN Connect app from the pool that check.py keeps.  
Only addresses, ports and countries come from VPN Gate. The certificates are the ones pinned in seed/."""
import base64, csv, datetime, ipaddress, json, pathlib, re, sys
root = pathlib.Path(__file__).resolve().parent.parent
pem = {k: (root / 'seed' / f).read_text().strip() for k, f in (('ca', 'vpngate-ca.txt'), ('cert', 'vpngate-client-cert.txt'), ('key', 'vpngate-client-key.txt'))}

def servers(path):
    for r in csv.reader(open(path, encoding='utf-8', errors='replace').read().splitlines()[2:]):
        if len(r) < 15: continue
        try: ok = ipaddress.IPv4Address(r[1]).is_global; t = base64.b64decode(r[14]).decode('ascii', 'replace')
        except ValueError: continue
        a = re.search(r'^remote (\S+) (\d{1,5})\s*$', t, re.M); p = re.search(r'^proto (tcp|udp)\s*$', t, re.M)
        if ok and a and p and a[1] == r[1] and 0 < int(a[2]) < 65536 and re.fullmatch('[A-Z]{2}', r[6]): yield dict(ip=r[1], port=int(a[2]), proto=p[1], cc=r[6], speed=int(r[4] or 0))

def profile(name, remotes):
    head = ['setenv FRIENDLY_NAME "%s"' % name, 'client', 'dev tun'] + ['remote %(ip)s %(port)d %(proto)s' % s for s in remotes]
    head += ['nobind', 'persist-key', 'persist-tun', 'connect-timeout 10', 'remote-cert-tls server', 'verify-x509-name opengw.net name', 'cipher AES-128-CBC', 'data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC', 'auth SHA1', 'verb 3']
    return '\n'.join(head) + '\n' + ''.join('<%s>\n%s\n</%s>\n' % (k, v, k) for k, v in pem.items())

NAMES = dict(JP='Japan', KR='Korea', SA='Saudi', TH='Thailand', VN='Vietnam', US='USA', CA='Canada', GB='UK', IN='India', ID='Indonesia', VE='Venezuela', GD='Grenada', RU='Russia', TW='Taiwan', DE='Germany', FR='France', NL='Netherlands', AU='Australia', BR='Brazil', PH='Philippines', MY='Malaysia')

def share(s): l = s['log'][-8:]; return l.count('w') / len(l)

def steady(pool, most=200):
    """For the Windows and Android programs, which move on by themselves when a server refuses: country, address, port, protocol."""
    l = [s for s in pool.values() if s['proto'] == 'tcp' and len(s['log']) > 1 and s['log'][-1] == 'w' and share(s) >= .7 and s['mbps'] >= 2]
    return ''.join('%(cc)s %(ip)s %(port)d %(proto)s\n' % s for s in sorted(l, key=lambda s: (-(share(s) == 1), -s['mbps']))[:most])

def best(pool, each):
    """The steadiest servers of each country, then the fastest. One server in each file: OpenVPN Connect stops at the first refusal and never tries a second address."""
    good = [s for s in pool.values() if s['log'][-1] == 'w' and s['mbps'] >= 2 and (len(s['log']) > 1 and share(s) >= .6 or s['cc'] not in ('JP', 'KR'))]
    good.sort(key=lambda s: (-share(s), -min(len(s['log']), 4), -s['mbps'])); seen = {}
    for s in good:
        n = seen[s['cc']] = seen.get(s['cc'], 0) + 1
        if n <= each: yield 'ZASH %s %d' % (NAMES.get(s['cc'], s['cc']), n), s

if __name__ == '__main__':
    # Writes everything the page and the Windows program read.
    pool = json.load(open(root / 'pool.json')); l = list(best(pool, 25)); out = root / 'profiles'; out.mkdir(exist_ok=True)
    if len(l) < 3: sys.exit('Too few working servers, so the page keeps the last ones')
    for f in out.glob('*.ovpn'): f.unlink()
    rows = []
    for name, s in l:
        f = name.replace(' ', '-') + '.ovpn'; (out / f).write_text(profile(name, [s])); rows.append(dict(cc=s['cc'], n=int(name.split()[-1]), mbps=s['mbps'], good=s['log'].count('w'), all=len(s['log']), file=f)); print(name, s['ip'], s['mbps'], s['log'])
    (root / 'servers.json').write_text(json.dumps(dict(checked=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), servers=rows), indent=1) + '\n'); (root / 'servers.txt').write_text(steady(pool))
