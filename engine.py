"""Network probes performed by the macOS host and Xray."""
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

from profiles import public_ip

ROOT = Path(__file__).resolve().parent
DATA = ROOT / '.local'
XRAY = ROOT.parent / 'tools/xray-26.11.9/xray'
CURL = '/usr/bin/curl'
HEALTH = 'https://www.gstatic.com/generate_204'
GOOGLE = 'https://www.google.com/search?q=weather'
YOUTUBE = 'https://www.youtube.com/generate_204'
SPEED = 'https://speed.cloudflare.com/__down?bytes='
ENV = {key: value for key, value in os.environ.items() if not key.lower().endswith('_proxy')}
ENV['TMPDIR'] = str(DATA)
STARTUP_LOCK = threading.Lock()

def command(*args, timeout=5):
    return subprocess.run(args, timeout=timeout, capture_output=True, text=True, env=ENV, check=True).stdout

def request(url, proxy=None, timeout=4, maximum=0):
    args = [CURL, '-q', '-sS', '--max-time', str(timeout), '-o', '/dev/null',
            '-w', '%{http_code} %{time_namelookup} %{time_appconnect} %{time_starttransfer} %{time_total} %{size_download} %{speed_download}']
    args += ['--proxy', proxy, '--noproxy', ''] if proxy else ['-4', '--noproxy', '*']
    if maximum:
        args += ['--max-filesize', str(maximum)]
    try:
        run = subprocess.run([*args, url], timeout=timeout+1, capture_output=True, text=True, env=ENV)
        status, dns, tls, first, total, size, speed = run.stdout.split()
        return dict(code=int(status), dns_ms=round(float(dns)*1000), tls_ms=round(float(tls)*1000),
                    latency_ms=round(float(first)*1000), total_ms=round(float(total)*1000), size=int(size),
                    mbps=round(float(speed)*8/1_000_000, 2), exit=run.returncode)
    except (ValueError, subprocess.TimeoutExpired):
        return dict(code=0, exit=28)

def stop_process(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

@contextlib.contextmanager
def tunnel(item, ip):
    outbound = json.loads(json.dumps(item['outbound']))
    next(iter(outbound['settings'].values()))[0]['address'] = ip
    with tempfile.TemporaryDirectory(dir=DATA) as directory:
        path = Path(directory)/'xray.json'
        process = None
        try:
            # Port assignment and readiness are serialized across this scanner's workers.
            with STARTUP_LOCK:
                with socket.socket() as sock:
                    sock.bind(('127.0.0.1', 0))
                    port = sock.getsockname()[1]
                cfg = {'log':{'loglevel':'none'},
                       'inbounds':[{'protocol':'socks','listen':'127.0.0.1','port':port}],
                       'outbounds':[outbound]}
                path.write_text(json.dumps(cfg))
                process = subprocess.Popen([str(XRAY),'run','-c',str(path)],cwd=ROOT,env=ENV,
                                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                for _ in range(25):
                    if process.poll() is not None:
                        raise RuntimeError('engine_start')
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.15):
                            pass
                        if process.poll() is not None:
                            raise RuntimeError('engine_start')
                        break
                    except ConnectionRefusedError:
                        time.sleep(.04)
                else:
                    raise RuntimeError('engine_start')
            yield f'socks5h://127.0.0.1:{port}'
        finally:
            if process:
                stop_process(process)


def direct_routes():
    routes = command('/usr/sbin/netstat', '-rn', '-f', 'inet')
    defaults = [line.split()[-1] for line in routes.splitlines() if line.startswith('default ')]
    if not defaults or not defaults[0].startswith('en') or any(
        any(word.startswith(('utun','ppp','ipsec','tun','tap')) for word in line.split())
        for line in routes.splitlines()
    ):
        raise RuntimeError('No verified direct IPv4 route')
    vpn = command('/usr/sbin/scutil', '--nc', 'list')
    if any(f'({state})' in vpn for state in ('Connected','Connecting','Reasserting','Disconnecting')):
        raise RuntimeError('System VPN is active')

def direct_network():
    direct_routes()
    if not any(request(url, timeout=4)['code'] in (200, 204) for url in
               ('https://api.github.com/', HEALTH)):
        raise RuntimeError('Direct DNS or HTTPS unavailable')

def probe(item, stopped):
    result = {'id':item['id'],'ok':False,'stage':'cancelled','timeouts':0}
    if stopped.is_set():
        return result
    try:
        start = time.monotonic()
        result['stage'] = 'dns'
        ip = public_ip(item['host'])
        result['dns_ms'] = round((time.monotonic()-start)*1000)
        start = time.monotonic()
        result['stage'] = 'tcp'
        with socket.create_connection((ip,item['port']), timeout=2):
            result['tcp_ms'] = round((time.monotonic()-start)*1000)
        if stopped.is_set():
            return result
        result['stage'] = 'xray'
        with tunnel(item,ip) as proxy:
            result['stage'] = 'https'
            web = request(HEALTH,proxy,timeout=4)
            result['timeouts'] += web['exit'] == 28
            if web['exit'] or web['code'] != 204:
                return result
            search = request(GOOGLE,proxy,timeout=5,maximum=1_000_000)
            result['timeouts'] += search['exit'] == 28
            if search['exit'] or search['code'] != 200 or search['size'] < 500:
                result['stage'] = 'google_search'
                return result
            result.update(ok=True, stage='verified', ip=ip, web_ms=web['latency_ms'],
                          google_ms=search['latency_ms'], tls_ms=web['tls_ms'])
    except (OSError,ValueError,RuntimeError) as error:
        result['timeouts'] += isinstance(error,TimeoutError)
    return result

def quality(item, quick, stopped, sample_bytes):
    import statistics
    from concurrent.futures import ThreadPoolExecutor
    result = dict(quick)
    samples, speeds = [], []
    try:
        with tunnel(item,quick['ip']) as proxy:
            services = {'youtube':(YOUTUBE,204),'instagram':('https://www.instagram.com/',200),
                        'telegram':('https://telegram.org/',200)}
            # Concurrent access checks use the same proxy, outside the speed measurement.
            def social(entry):
                name,(url,status) = entry
                data = request(url,proxy,timeout=5,maximum=2_000_000)
                return name, data['exit'] == 0 and data['code'] == status, data['exit'] == 28
            with ThreadPoolExecutor(max_workers=3) as pool:
                for name,ok,timeout in pool.map(social,services.items()):
                    result[name] = ok
                    result['timeouts'] += timeout
            for index in range(3):
                if stopped.is_set():
                    break
                web = request(HEALTH,proxy)
                result['timeouts'] += web['exit'] == 28
                if web['exit'] == 0 and web['code'] == 204:
                    samples.append(web['latency_ms'])
                size = sample_bytes if index < 2 else sample_bytes * 2
                speed = request(SPEED+str(size),proxy,timeout=10,maximum=size)
                result['timeouts'] += speed['exit'] == 28
                if speed['exit'] == 0 and speed['code'] == 200 and speed['size'] == size:
                    speeds.append(speed['mbps'])
            if stopped.is_set():
                return result
        start = time.monotonic()
        with tunnel(item,quick['ip']) as proxy:
            web = request(HEALTH,proxy)
            result['timeouts'] += web['exit'] == 28
            if web['exit'] == 0 and web['code'] == 204:
                result['reconnect_ms'] = round((time.monotonic()-start)*1000)
    except (OSError,RuntimeError):
        pass
    result.update(stability=round(len(samples)/3,3), disconnects=3-len(samples),
                  jitter_ms=round(statistics.pstdev(samples),1) if len(samples)>1 else None,
                  mbps=round(statistics.median(speeds),2) if speeds else None,
                  sustained_mbps=min(speeds) if len(speeds)==3 else None)
    return result
