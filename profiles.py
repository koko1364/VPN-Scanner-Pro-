import base64
import hashlib
import ipaddress
import json
import re
import socket
import uuid
from urllib.parse import parse_qsl, unquote, urlsplit

def decode(value):
    value = b''.join(value.split())
    return base64.b64decode(value + b'=' * (-len(value) % 4), altchars=b'-_', validate=True)

def lines(body):
    if b'://' not in body:
        body = decode(body)
    return body.decode('utf-8-sig').splitlines()

def parse(line):
    line = line.strip()
    if len(line) > 8192 or not re.match(r'^(vless|vmess|trojan|ss)://', line):
        return None
    kind, raw = line.split('://', 1)
    if kind == 'vmess':
        obj = json.loads(decode(raw.split('#', 1)[0].encode()))
        host, port, secret = str(obj['add']), int(obj['port']), str(obj['id'])
        fields = {'type': obj.get('net', 'tcp'), 'security': obj.get('tls') or 'none',
                  'sni': obj.get('sni'), 'host': obj.get('host'), 'path': obj.get('path'),
                  'headerType': obj.get('type') or 'none', 'fp': obj.get('fp'),
                  'alpn': obj.get('alpn')}
        settings = {'vnext': [{'users': [{'id': str(uuid.UUID(secret)), 'alterId': int(obj.get('aid') or 0),
                                         'security': obj.get('scy') or 'auto'}]}]}
    else:
        if kind == 'ss' and '@' not in raw.split('#', 1)[0]:
            payload, _, fragment = raw.partition('#')
            raw = decode(payload.encode()).decode() + ('#' + fragment if fragment else '')
        uri = urlsplit(kind + '://' + raw)
        host, port, secret = uri.hostname, uri.port, unquote(uri.netloc.rsplit('@', 1)[0])
        pairs = parse_qsl(uri.query, keep_blank_values=True, max_num_fields=50)
        fields = dict(pairs)
        if len(pairs) != len(fields):
            return None
        if kind == 'vless':
            encryption = fields.get('encryption', 'none')
            if encryption != 'none':
                return None
            flow = fields.get('flow', '')
            if flow not in ('', 'xtls-rprx-vision'):
                return None
            settings = {'vnext': [{'users': [{'id': str(uuid.UUID(secret)), 'encryption': encryption, 'flow': flow}]}]}
        elif kind == 'trojan':
            settings = {'servers': [{'password': secret}]}
        else:
            if ':' not in secret:
                secret = decode(secret.encode()).decode()
            method, password = secret.split(':', 1)
            if method not in ('aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305',
                              '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305'):
                return None
            settings = {'servers': [{'method': method, 'password': password}]}
    if not host or not port or not secret or not 1 <= port <= 65535:
        return None
    host = host.lower().rstrip('.')
    if not re.fullmatch(r'[a-z0-9.-]{1,253}', host):
        return None
    permitted = {'type','security','sni','host','path','fp','alpn','flow','encryption','pbk','sid','spx',
                 'serviceName','mode','headerType','allowInsecure','insecure','authority'}
    if set(fields) - permitted or any(fields.get(k) not in (None, '', '0', 'false') for k in ('allowInsecure','insecure')):
        return None
    transport = fields.get('type') or 'tcp'
    security = fields.get('security') or ('tls' if kind == 'trojan' else 'none')
    if transport not in ('tcp','raw','ws','grpc','xhttp','httpupgrade') or security not in ('none','tls','reality'):
        return None
    if fields.get('headerType') not in (None, '', 'none'):
        return None
    stream = {'network': 'raw' if transport == 'tcp' else transport, 'security': security}
    sni = fields.get('sni') or host
    if security == 'tls':
        stream['tlsSettings'] = {'serverName': sni}
        for key, value in (('fingerprint', fields.get('fp')), ('alpn', fields['alpn'].split(',') if fields.get('alpn') else None)):
            if value:
                stream['tlsSettings'][key] = value
    if security == 'reality':
        if not fields.get('pbk') or not fields.get('sni'):
            return None
        stream['realitySettings'] = {'serverName': sni, 'fingerprint': fields.get('fp') or 'chrome',
                                     'password': fields['pbk'], 'shortId': fields.get('sid', ''),
                                     'spiderX': fields.get('spx', '')}
    if transport in ('ws','xhttp','httpupgrade'):
        stream[transport + 'Settings'] = {'path': fields.get('path') or '/', 'host': fields.get('host') or host}
    if transport == 'xhttp' and fields.get('mode'):
        stream['xhttpSettings']['mode'] = fields['mode']
    if transport == 'grpc':
        stream['grpcSettings'] = {'serviceName': fields.get('serviceName') or fields.get('path') or '',
                                  'multiMode': fields.get('mode') == 'multi', 'authority': fields.get('authority') or ''}
    server = next(iter(settings.values()))[0]
    server.update(address=host, port=port)
    outbound = {'protocol': 'shadowsocks' if kind == 'ss' else kind, 'settings': settings, 'streamSettings': stream}
    key = hashlib.sha256(json.dumps(outbound, sort_keys=True).encode()).hexdigest()
    return {'id': key, 'uri': line, 'kind': kind, 'host': host, 'port': port, 'outbound': outbound,
            'security': security, 'tv': transport != 'httpupgrade'}

def public_ip(host):
    addresses = {row[4][0] for row in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)}
    if not addresses or any(not ipaddress.ip_address(ip).is_global for ip in addresses):
        raise ValueError('non-public IPv4')
    return min(addresses)
