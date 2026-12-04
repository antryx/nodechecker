"""No subscriptions, sockets, subprocesses, latency/speed or IP probes.
Test the pinned upstream's config loader and HTTP handler using synthetic data.
"""
import ast
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

source = Path(sys.argv.pop(1)).resolve()
text = source.read_text(encoding='utf-8')
tree = ast.parse(text, filename=str(source))
spec = importlib.util.spec_from_file_location('singbox_upstream', source)
upstream = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upstream)

class OfflineReview(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        core = {'outbounds': [
            {'tag': 'alpha', 'type': 'vless', 'server': 'first.invalid', 'server_port': 443,
             'uuid': 'synthetic', 'domain_resolver': {'server':'custom-dns'}, 'detour': 'relay'},
            {'tag': 'alpha', 'type': 'trojan', 'server': 'second.invalid', 'server_port': 8443},
            {'tag': 'relay', 'type': 'shadowsocks', 'server': 'relay.invalid', 'server_port': 444},
            {'tag': 'ignored', 'type': 'example-unknown', 'server': 'other.invalid'},
            {'tag': 'direct', 'type': 'direct'}
        ]}
        groups = {'items': [
            {'groupid':'first','remark':'group-one','servers':[{'tag':'alpha'}]},
            {'groupid':'second','remark':'group-two','servers':[{'tag':'alpha'}]}
        ]}
        self.core = base/'core.json'; self.sub = base/'groups.json'
        self.core.write_text(json.dumps(core)); self.sub.write_text(json.dumps(groups))
        self.addCleanup(mock.patch.stopall)
        mock.patch.dict(os.environ, {'TEMP':self.temp.name}).start()
        mock.patch.object(socket, 'socket', side_effect=AssertionError('socket prohibited')).start()
        mock.patch.object(subprocess, 'Popen', side_effect=AssertionError('subprocess prohibited')).start()
        self.tester = upstream.SpeedTest(str(self.core), str(self.sub), '/unused/sing-box', 1024, 5)

    def test_structure_and_no_named_media_detectors(self):
        names = {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.assertTrue({'_test_one','run_test','ping_all','_gen_cfg'} <= names)
        for term in ('netflix','disney','youtube','chatgpt','openai','claude','gemini','解锁','流媒体'):
            self.assertNotIn(term, text.lower())
        self.assertNotIn('unlock', self.tester._blank())

    def test_loader_accepts_known_types_and_first_duplicate(self):
        self.assertEqual([n['tag'] for n in self.tester.nodes], ['alpha', 'relay'])
        n = self.tester.nodes[0]
        self.assertEqual((n['type'],n['server'],n['port']), ('vless','first.invalid',443))
        self.assertEqual(n['subgroup'],'group-two')
        self.assertEqual(self.tester.results['alpha']['status'],'pending')

    def test_generated_config_keeps_unresolved_detour(self):
        node = self.tester.nodes[0]
        cfg = self.tester._gen_cfg(node,19001)
        self.assertEqual(cfg['inbounds'][0]['listen'], '127.0.0.1')
        selected = cfg['outbounds'][0]
        self.assertEqual(cfg['route']['final'], '__t__')
        self.assertEqual(selected['tag'],'__t__')
        self.assertNotIn('domain_resolver',selected)
        self.assertIn('domain_resolver',node['outbound'])
        self.assertEqual(selected['detour'],'relay')
        self.assertNotIn('relay',{ob['tag'] for ob in cfg['outbounds']})

    def test_config_post_sends_two_response_attempts(self):
        # Exercise Handler without a server, socket, or actual requests.
        h = object.__new__(upstream.Handler)
        h.tester = self.tester
        body = json.dumps({'timeout':11}).encode()
        h.path = '/api/config'; h.headers = {'Content-Length':str(len(body))}; h.rfile = io.BytesIO(body)
        response = []
        h._json = lambda code, obj: response.append(('json', code))
        h.send_error = lambda code: response.append(('error', code))
        h.do_POST()
        self.assertEqual(self.tester.timeout, 11)
        self.assertEqual(response, [('json',200),('error',404)])

if __name__ == '__main__':
    unittest.main(verbosity=2)
