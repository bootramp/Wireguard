import http.client
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'runtime'))
import wg_health as health

class HandshakeHealthTests(unittest.TestCase):
    def result(self,text):
        return subprocess.CompletedProcess([],0,text,'')

    def test_all_peers_must_have_recent_handshakes(self):
        with patch.object(health.subprocess,'run',return_value=self.result('peer1 900\npeer2 1000\n')):
            self.assertTrue(health.healthy('wg0',120,now=1000))
        with patch.object(health.subprocess,'run',return_value=self.result('peer1 900\npeer2 800\n')):
            self.assertFalse(health.healthy('wg0',120,now=1000))

    def test_empty_never_future_and_invalid_handshakes_are_down(self):
        for text in ('','peer 0\n','peer 1001\n','peer invalid\n','peer\n'):
            with self.subTest(text=text),patch.object(health.subprocess,'run',return_value=self.result(text)):
                self.assertFalse(health.healthy('wg0',120,now=1000))

    def test_command_timeout_or_failure_is_down(self):
        for error in (FileNotFoundError(),subprocess.TimeoutExpired('wg',5),subprocess.CalledProcessError(1,'wg')):
            with self.subTest(error=type(error).__name__),patch.object(health.subprocess,'run',side_effect=error):
                self.assertFalse(health.healthy('wg0',120))

    def test_real_http_responses_and_head(self):
        server=health.ThreadingHTTPServer(('127.0.0.1',0),health.WGHealthHandler)
        server.wg_interface='wg0';server.max_age=120
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        try:
            for method,path,state,status,body in (
                ('GET','/',True,200,b'UP\n'),
                ('GET','/health',False,503,b'DOWN\n'),
                ('HEAD','/health',True,200,b''),
                ('GET','/unknown',True,404,b'NOT FOUND\n'),
            ):
                with self.subTest(method=method,path=path),patch.object(health,'healthy',return_value=state):
                    connection=http.client.HTTPConnection(*server.server_address,timeout=3)
                    connection.request(method,path);response=connection.getresponse()
                    self.assertEqual(response.status,status)
                    self.assertEqual(response.read(),body)
                    self.assertEqual(response.getheader('Cache-Control'),'no-store')
                    connection.close()
        finally:
            server.shutdown();server.server_close();worker.join(timeout=3)
