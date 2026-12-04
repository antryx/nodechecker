"""Offline synthetic boundary tests of NodeScope's original check_unlocks."""
import unittest
from unittest.mock import patch
from nodescope import tester

class Response:
    status_code = 200
    def __init__(self, url, text='generic challenge page'):
        self.url=url
        self.text=text
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def iter_content(self, chunk_size): yield self.text.encode()
    def json(self): return {'code': -1}

class BoundaryTests(unittest.TestCase):
    def test_generic_http_200_pages_are_positive(self):
        def fake_get(url, **kwargs):
            return Response(url)
        with patch('nodescope.tester.requests.get', side_effect=fake_get):
            results=tester.check_unlocks(1, country_code=None)
        self.assertTrue(results['gemini'])
        self.assertTrue(results['netflix'])
        self.assertTrue(results['disney'])
        self.assertTrue(results['chatgpt'])
    def test_unauthenticated_claude_api_is_positive(self):
        def fake_get(url, **kwargs):
            response=Response(url, 'missing api-key')
            if 'api.anthropic.com' in url: response.status_code=401
            return response
        with patch('nodescope.tester.requests.get', side_effect=fake_get):
            results=tester.check_unlocks(1, country_code=None)
        self.assertTrue(results['claude'])
    def test_explicit_geo_guard_changes_result(self):
        with patch('nodescope.tester.requests.get', side_effect=lambda url, **kw: Response(url)):
            results=tester.check_unlocks(1, country_code=None)
        self.assertTrue(results['gemini'])
        self.assertFalse(tester._apply_region_unlock_guard(results, 'HK')['gemini'])
if __name__=='__main__': unittest.main()
