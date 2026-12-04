"""Synthetic HTTP response tests of unmodified node-filter unlock functions."""
import unittest
from unittest.mock import patch
import requests
from filter import unlock

class Response:
    def __init__(self,status,text): self.status_code=status;self.text=text

class BoundaryTests(unittest.TestCase):
    def check(self, service,status,text):
        with patch('filter.unlock.requests.get',return_value=Response(status,text)):
            return unlock.check_single_unlock(1,service,timeout=1)
    def test_chatgpt_error_page_matches_positive(self):
        self.assertTrue(self.check('ChatGPT',403,'Request is not allowed'))
        self.assertFalse(self.check('ChatGPT',403,'Request is not allowed: disallowed ISP'))
    def test_gemini_marker_on_error_page(self):
        self.assertTrue(self.check('Gemini',403,'45631641,null,true'))
    def test_claude_invalid_country_and_error_status(self):
        self.assertTrue(self.check('Claude',500,'loc=\n'))
        self.assertTrue(self.check('Claude',500,'loc=NOTACOUNTRY\n'))
        self.assertFalse(self.check('Claude',200,'loc=HK\n'))
    def test_generic_200_homepage_is_positive(self):
        for svc in ('Copilot','YouTube'):
            with self.subTest(service=svc):self.assertTrue(self.check(svc,200,'generic challenge page'))
    def test_request_error_is_false(self):
        with patch('filter.unlock.requests.get',side_effect=requests.ConnectionError('offline')):
            self.assertFalse(unlock.check_single_unlock(1,'ChatGPT'))
if __name__=='__main__':unittest.main()
