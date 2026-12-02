"""Measure public VPN profiles on this Mac and prepare the existing GitHub feeds."""
import argparse
import base64
import collections
from concurrent.futures import ThreadPoolExecutor
import contextlib
import fcntl
import json
import os
import re
import signal
import sqlite3
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

from engine import CURL, DATA, ENV, ROOT, XRAY, direct_network, direct_routes, probe, quality
from profiles import lines, parse

INTERVAL = 300
SOURCE_INTERVAL = 600
LIMITS = {'v2box.txt':100, 'tizy.txt':50, 'tizy-base64.txt':50, 'tizy-clean.txt':50}

def atomic(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        handle.write(content)
        temporary = handle.name
    os.replace(temporary,path)

def fetch(url, maximum=8_000_000):
    if urlsplit(url).scheme != 'https':
        raise ValueError('Use the corresponding HTTPS source')
    return subprocess.run([CURL,'-q','-4','--noproxy','*','-fsS','--max-time','12',
                           '--max-filesize',str(maximum),'--proto','=https',url],
                          capture_output=True,timeout=14,env=ENV,check=True).stdout

def source_profiles(url):
    valid = {}
    try:
        rows = lines(fetch(url))
        for line in rows:
            if re.match(r'^#?subscription-userinfo\s*:',line,re.IGNORECASE):
                expiry = re.search(r'expire\s*=\s*(\d+)',line,re.IGNORECASE)
                if expiry and 0 < int(expiry.group(1)) <= time.time():
                    return {}, 'expired'
        for line in rows:
            try:
                profile = parse(line)
                if profile:
                    valid[profile['id']] = profile
            except (ValueError,TypeError,KeyError,AttributeError):
                continue
        return valid, 'ok'
    except (ValueError,subprocess.SubprocessError):
        return valid, 'https_only' if url.startswith('http:') else 'unavailable'

def discover():
    # Search public, licensed repositories. Record candidates for source review.
    url = ('https://api.github.com/search/repositories?q=topic%3Av2ray-configs+stars%3A%3E%3D10'
           '&sort=updated&per_page=20')
    path = DATA/'discovered.json'
    if path.exists() and time.time()-path.stat().st_mtime < 3600:
        return
    try:
        data = json.loads(fetch(url,1_000_000))
        found = [dict(repository=r['full_name'],stars=r['stargazers_count'],pushed_at=r['pushed_at'],
                      license=r['license']['spdx_id'],url=r['html_url'])
                 for r in data['items'] if r.get('license') and r['license']['spdx_id'] not in ('NOASSERTION','OTHER')
                 and not r['archived'] and not r['fork']]
        atomic(path,json.dumps(found).encode())
    except (ValueError,KeyError,subprocess.SubprocessError):
        pass

def collect(cache):
    configured = json.loads((ROOT/'sources.json').read_text())
    with ThreadPoolExecutor(max_workers=8) as pool:
        for url,(profiles,state) in zip(configured,pool.map(source_profiles,configured)):
            if state == 'ok':
                cache[url] = profiles
            elif state == 'expired':
                cache.pop(url,None)
            yield url,state,len(profiles)

def eligible(result):
    return (result['ok'] and result.get('stability',0) >= 2/3 and
            result.get('reconnect_ms') is not None and (result.get('mbps') or 0) >= 1)

def web_rank(result, prior):
    social = sum(result.get(site,False) for site in ('youtube','instagram','telegram'))
    return (result['web_ms'] + result['google_ms'] +
            500*result['disconnects'] + 350*result['timeouts'] +
            250*(3-social) - 200*prior - min(result['mbps'],100)*4)

def render(results, items, prior):
    valid = [r for r in results.values() if eligible(r)]
    web = sorted(valid,key=lambda r:(web_rank(r,prior.get(r['id'],0)),r['id']))
    def video_filter(r):
        return (items[r['id']]['tv'] and r.get('youtube') and
                (r.get('sustained_mbps') or 0) >= 25 and r['stability'] == 1 and
                r['reconnect_ms'] <= 5000)
    tv = sorted(filter(video_filter,valid),key=lambda r:(-r['sustained_mbps'],
                -prior.get(r['id'],0),r['timeouts'],r['reconnect_ms'],r['id']))[:50]
    def plain(entries):
        return ''.join(items[r['id']]['uri']+'\n' for r in entries).encode()
    streams = {'v2box.txt':plain(web[:100]),'tizy.txt':plain(tv)}
    streams['tizy-base64.txt'] = base64.b64encode(streams['tizy.txt'])
    clean = []
    for r in tv:
        profile = items[r['id']]
        if profile['kind'] == 'vless' and profile['security'] == 'reality' and profile['outbound']['streamSettings']['network'] == 'raw':
            clean.append(profile['uri'].split('#',1)[0] + '#TIZY-' + str(len(clean)+1))
    streams['tizy-clean.txt'] = ''.join(line+'\n' for line in clean).encode()
    return streams

def ordered_candidates(active, cache, turn, limit):
    selected = dict(active)
    groups = []
    for profiles in cache.values():
        values = [value for key,value in profiles.items() if key not in active]
        if values:
            offset = turn * max(1,limit//max(1,len(cache))) % len(values)
            groups.append(collections.deque(values[offset:]+values[:offset]))
    while groups and len(selected) < limit:
        for group in groups:
            value = group.popleft()
            selected.setdefault(value['id'],value)
        groups = [group for group in groups if group]
    return dict(list(selected.items())[:limit])

def profiles_in(streams):
    result = {}
    for body in streams.values():
        for uri in body.decode().splitlines():
            try:
                item = parse(uri)
                if item:
                    result[item['id']] = item
            except (ValueError,TypeError,KeyError,AttributeError):
                continue
    return result

class Scanner:
    def __init__(self,args,db):
        self.args,self.db = args,db
        self.cache = {}
        self.last_fetch = 0
        self.source_stats = []
        self.end = threading.Event()
        self.db.execute('CREATE TABLE IF NOT EXISTS cycles(at INTEGER PRIMARY KEY, summary TEXT)')
        self.db.execute('CREATE TABLE IF NOT EXISTS probes(at INTEGER, id TEXT, body TEXT, PRIMARY KEY(at,id))')
        self.db.execute('CREATE TABLE IF NOT EXISTS feeds(name TEXT PRIMARY KEY, at INTEGER, body BLOB)')

    def last_feeds(self):
        return {name:body for name,body in self.db.execute('SELECT name, body FROM feeds')}

    def active(self):
        previous = self.last_feeds()
        active = {name:previous[name] if name in previous else (ROOT/name).read_bytes()
                  for name in ('v2box.txt','tizy.txt')}
        return profiles_in(active)

    def prior(self):
        scores = {}
        for key,avg in self.db.execute(
            """SELECT id, AVG(json_extract(body,'$.eligible')) FROM probes
               WHERE at >= ? GROUP BY id""",(int(time.time())-86400,)):
            scores[key] = avg or 0
        return scores

    def cycle(self):
        at = int(time.time())
        summary = {'at':at,'state':'failed'}
        results = {}
        interrupted = threading.Event()
        watcher_done = threading.Event()
        def watch():
            while not watcher_done.wait(2):
                try:
                    direct_routes()
                except (RuntimeError,subprocess.SubprocessError):
                    interrupted.set()
                    return
                if self.end.is_set():
                    interrupted.set()
                    return
        watcher = None
        try:
            direct_network()
            watcher = threading.Thread(target=watch,daemon=True)
            watcher.start()
            if time.monotonic()-self.last_fetch >= SOURCE_INTERVAL or not self.cache:
                self.last_fetch = time.monotonic()
                self.source_stats = list(collect(self.cache))
                discover()
            active = self.active()
            items = ordered_candidates(active,self.cache,at//INTERVAL,self.args.limit)
            if not items:
                raise RuntimeError('No valid public profiles available')
            with ThreadPoolExecutor(max_workers=self.args.workers) as executor:
                results = dict(zip(items,executor.map(lambda item:probe(item,interrupted),items.values())))
                failed = [key for key,r in results.items() if key in active and not r['ok']]
                for key,retry in zip(failed,executor.map(lambda key:probe(items[key],interrupted),failed)):
                    retry['timeouts'] += results[key]['timeouts']
                    retry['retested'] = True
                    results[key] = retry
            prior = self.prior()
            shortlist = sorted((r for r in results.values() if r['ok']),
                               key=lambda r:(r['web_ms']+r['google_ms']-200*prior.get(r['id'],0),r['id']))[:self.args.deep]
            with ThreadPoolExecutor(max_workers=self.args.deep_workers) as executor:
                qualified = executor.map(lambda r:quality(items[r['id']],r,interrupted,self.args.sample_bytes),shortlist)
                results.update((r['id'],r) for r in qualified)
            direct_network()
            if interrupted.is_set() or self.end.is_set():
                raise RuntimeError('Interrupted or direct route changed')
            streams = render(results,items,prior)
            with self.db:
                self.db.executemany('INSERT OR REPLACE INTO feeds VALUES (?,?,?)',
                                    ((name,at,body) for name,body in streams.items() if body))
            counts = {name:len((base64.b64decode(body) if name=='tizy-base64.txt' else body).splitlines()) for name,body in streams.items()}
            summary.update(state='done' if streams['v2box.txt'] else 'stale',
                           candidates=len(items),tunnel_passes=sum(r['ok'] for r in results.values()),
                           quality_tested=len(shortlist),verified=counts,sources=self.source_stats)
            # A local test never stages or writes the tracked feeds.
            for name,body in self.last_feeds().items():
                atomic(DATA/name,body)
            if self.args.publish:
                from publisher import publish
                fresh = {name:body for name,body in streams.items() if body}
                summary['publication'] = publish(fresh) if fresh else 'preserved'
        except (ValueError,OSError,RuntimeError,subprocess.SubprocessError) as error:
            summary['error'] = str(error) if isinstance(error,RuntimeError) else type(error).__name__
        finally:
            watcher_done.set()
            if watcher:
                watcher.join()
        summary['feeds'] = {name:{'verified_at':verified_at,'age_seconds':max(0,int(time.time())-verified_at),
                                  'retained':verified_at != at}
                            for name,verified_at in self.db.execute('SELECT name, at FROM feeds')}
        summary['duration_seconds'] = max(0,int(time.time())-at)
        summary['probe_stages'] = dict(collections.Counter(r['stage'] for r in results.values()))
        with self.db:
            self.db.execute('INSERT OR REPLACE INTO cycles VALUES (?,?)',(at,json.dumps(summary)))
            self.db.executemany('INSERT OR REPLACE INTO probes VALUES (?,?,?)',
                ((at,key,json.dumps({**{k:v for k,v in r.items() if k!='ip'},'eligible':eligible(r)})) for key,r in results.items()))
            self.db.execute('DELETE FROM probes WHERE at < ?',(at-7*86400,))
            self.db.execute('DELETE FROM cycles WHERE at < ?',(at-30*86400,))
        atomic(DATA/'status.json',json.dumps(summary,indent=2).encode())
        print(json.dumps(summary),flush=True)
        return summary['state'] in ('done','stale') and not summary.get('error')

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode',choices=('once','daemon'))
    parser.add_argument('--publish',action='store_true')
    parser.add_argument('--limit',type=int,default=300)
    parser.add_argument('--workers',type=int,default=16)
    parser.add_argument('--deep',type=int,default=12)
    parser.add_argument('--deep-workers',type=int,default=3)
    parser.add_argument('--sample-bytes',type=int,default=2_000_000)
    args = parser.parse_args()
    if not (1 <= args.limit <= 300 and 1 <= args.workers <= 20 and 1 <= args.deep <= 50
            and 1 <= args.deep_workers <= 6 and 250_000 <= args.sample_bytes <= 10_000_000):
        parser.error('Invalid scan limits')
    if not XRAY.is_file():
        parser.error('Project Xray binary is missing')
    os.umask(0o077)
    DATA.mkdir(mode=0o700,exist_ok=True)
    with (DATA/'scan.lock').open('w') as lock, contextlib.closing(sqlite3.connect(DATA/'scan.sqlite3')) as db:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.exit(1,'Scan is already running\n')
        scanner = Scanner(args,db)
        for sig in (signal.SIGTERM,signal.SIGINT):
            signal.signal(sig,lambda *_:scanner.end.set())
        while not scanner.end.is_set():
            start = time.monotonic()
            ok = scanner.cycle()
            if args.mode == 'once':
                return 0 if ok else 1
            scanner.end.wait(max(0,INTERVAL-(time.monotonic()-start)))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
