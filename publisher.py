"""Publish a verified generation to the fixed repository through its Git refs API."""
import base64
import hashlib
import json
import subprocess
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from engine import ROOT

API = 'https://api.github.com/repos/koko1364/VPN-Scanner-Pro-'
KEYCHAIN_SERVICE = 'VPN-Scanner-Pro GitHub publisher'
FEEDS = {'v2box.txt','tizy.txt','tizy-base64.txt','tizy-clean.txt'}

def blob_id(content):
    return hashlib.sha1(f'blob {len(content)}\0'.encode()+content).hexdigest()

def publish(feeds):
    if not feeds or not set(feeds) <= FEEDS or not all(feeds.values()):
        raise RuntimeError('No valid publication')
    try:
        token = subprocess.run(['/usr/bin/security','find-generic-password','-s',KEYCHAIN_SERVICE,'-w'],
                               text=True,capture_output=True,timeout=8,check=True).stdout.strip()
    except subprocess.SubprocessError:
        raise RuntimeError('GitHub Keychain credential unavailable') from None
    if not token:
        raise RuntimeError('GitHub Keychain credential unavailable')
    opener = build_opener(ProxyHandler({}))
    def api(path, body=None, method=None):
        data = json.dumps(body).encode() if body is not None else None
        headers = {'Authorization':f'Bearer {token}','Accept':'application/vnd.github+json',
                   'Content-Type':'application/json','User-Agent':'VPN-Scanner-Pro'}
        try:
            with opener.open(Request(API+path,data=data,headers=headers,method=method),timeout=10) as response:
                return json.load(response)
        except HTTPError as error:
            raise RuntimeError(f'GitHub publication returned HTTP {error.code}') from None
        except (URLError,TimeoutError):
            raise RuntimeError('GitHub publication connection failed') from None

    head = api('/git/ref/heads/main')['object']['sha']
    tree = api(f'/git/commits/{head}')['tree']['sha']
    # Refuse publication until main includes the reviewed, read-only Workflow.
    approved_paths = {'.github/workflows/scan.yml','scanner.py','profiles.py','engine.py','publisher.py','sources.json'}
    remote = {entry['path']:entry['sha'] for entry in api(f'/git/trees/{tree}?recursive=1')['tree']}
    if any(remote.get(path) != blob_id((ROOT/path).read_bytes()) for path in approved_paths):
        raise RuntimeError('main does not match the reviewed scanner and read-only workflow')
    changes = {name:body for name,body in feeds.items() if remote.get(name)!=blob_id(body)}
    if not changes:
        return 'unchanged'
    entries = []
    for name,body in changes.items():
        sha = api('/git/blobs',{'content':base64.b64encode(body).decode(),'encoding':'base64'})['sha']
        entries.append({'path':name,'mode':'100644','type':'blob','sha':sha})
    new_tree = api('/git/trees',{'base_tree':tree,'tree':entries})['sha']
    commit = api('/git/commits',{'message':'Update subscriptions verified on Mac',
                                'tree':new_tree,'parents':[head]})['sha']
    api('/git/refs/heads/main',{'sha':commit,'force':False},'PATCH')
    return commit
