import base64
import unittest

from profiles import lines, parse
from publisher import blob_id
from scanner import ordered_candidates, render

UUID = 'c0d7e290-6d3b-48c6-9fcc-2f21c5581314'

def profile(host, label=''):
    return parse(f'vless://{UUID}@{host}:443?security=reality&sni=example.com&pbk=example#'+label)

def result(item, **updates):
    return dict(id=item['id'], ok=True, web_ms=150, google_ms=300, stability=1,
                reconnect_ms=900, disconnects=0, timeouts=0, mbps=32, sustained_mbps=28,
                youtube=True, instagram=True, telegram=True, **updates)

class ScannerTests(unittest.TestCase):
    def test_duplicates_ignore_labels(self):
        item = profile('example.net','one')
        self.assertEqual(item['id'],profile('example.net','two')['id'])
        self.assertEqual(lines(base64.b64encode(item['uri'].encode())),[item['uri']])

    def test_active_candidates_are_retested_first(self):
        active = profile('active.example')
        new = profile('new.example')
        selected = ordered_candidates({active['id']:active},{'source':{new['id']:new}},12,1)
        self.assertEqual(list(selected),[active['id']])

    def test_tcp_only_and_slow_profiles_cannot_enter_video_feed(self):
        slow = profile('slow.example')
        valid = profile('fast.example')
        tcp = profile('tcp.example')
        items = {x['id']:x for x in (slow,valid,tcp)}
        measurements = {slow['id']:{**result(slow),'sustained_mbps':8},valid['id']:result(valid),
                        tcp['id']:{'id':tcp['id'],'ok':False,'tcp_ms':12}}
        output = render(measurements,items,{})
        self.assertEqual(len(output['v2box.txt'].splitlines()),2)
        self.assertEqual(output['tizy.txt'],valid['uri'].encode()+b'\n')
        self.assertEqual(base64.b64decode(output['tizy-base64.txt']),output['tizy.txt'])
        self.assertTrue(output['tizy-clean.txt'].endswith(b'#TIZY-1\n'))

    def test_unqualified_scan_produces_no_publishable_values(self):
        self.assertFalse(any(render({}, {}, {}).values()))

    def test_git_blob_identifier(self):
        self.assertEqual(blob_id(b''),'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391')

if __name__ == '__main__':
    unittest.main()
