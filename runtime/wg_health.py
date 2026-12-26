#!/usr/bin/python3
"""Optional HTTP handshake monitor for Uptime Kuma."""
import argparse
import ipaddress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import subprocess
import time


def healthy(interface, max_age, now=None):
    try:
        result = subprocess.run(
            ['wg', 'show', interface, 'latest-handshakes'],
            capture_output=True, text=True, check=True, timeout=5,
        )
        rows = result.stdout.splitlines()
        if not rows:
            return False
        current_time = time.time() if now is None else now
        for row in rows:
            fields = row.split()
            if len(fields) != 2:
                return False
            stamp = int(fields[1])
            if stamp <= 0 or not 0 <= current_time - stamp <= max_age:
                return False
        return True
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


class WGHealthHandler(BaseHTTPRequestHandler):
    timeout = 5

    def reply(self, include_body):
        if self.path not in ('/', '/health'):
            code, body = 404, b'NOT FOUND\n'
        elif healthy(self.server.wg_interface, self.server.max_age):
            code, body = 200, b'UP\n'
        else:
            code, body = 503, b'DOWN\n'
        self.send_response(code)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def do_GET(self):
        self.reply(True)

    def do_HEAD(self):
        self.reply(False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--interface', default='wg0')
    parser.add_argument('--bind', default='0.0.0.0', type=ipaddress.IPv4Address)
    parser.add_argument('--port', default=8080, type=int)
    parser.add_argument('--max-age', default=120, type=int)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or args.max_age <= 0:
        parser.error('Port must be 1..65535 and maximum handshake age must be positive.')
    with ThreadingHTTPServer((str(args.bind), args.port), WGHealthHandler) as server:
        server.wg_interface = args.interface
        server.max_age = args.max_age
        server.serve_forever()


if __name__ == '__main__':
    main()
