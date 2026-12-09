import http.client
import http.server
import base64
import hashlib
import json
import os
import re
import pathlib
import signal
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/ws' and self.headers.get('Upgrade', '').lower() == 'websocket':
            key = self.headers['Sec-WebSocket-Key']
            accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
            self.send_response(101)
            self.send_header('Upgrade', 'websocket')
            self.send_header('Connection', 'Upgrade')
            self.send_header('Sec-WebSocket-Accept', accept)
            self.end_headers()
            self.wfile.write(b'\x81\x05hello')
            self.wfile.flush()
            time.sleep(0.2)
            return
        body = ('target received ' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Set-Cookie', 'session=real-response-secret; HttpOnly')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    target = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    proxy_port, mcp_port = free_port(), free_port()
    with tempfile.TemporaryDirectory(prefix='vexar-smoke-') as temp:
        config_dir = pathlib.Path(temp)
        (config_dir / 'mcp.json').write_text(json.dumps({
            'enabled': True, 'level': 'readwrite', 'mask': False,
            'addr': f'127.0.0.1:{mcp_port}', 'token': 'local-smoke-test-token'
        }))
        proc = subprocess.Popen([
            str(ROOT / 'dist-release/vexar-cli-linux-amd64'), '-addr', f'127.0.0.1:{proxy_port}',
            '-cadir', temp, '-mcp', '-scope', '127.0.0.1'
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        endpoint = f'http://127.0.0.1:{mcp_port}/mcp'

        def rpc(method, params=None, auth=True):
            data = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params or {}}).encode()
            headers = {'Content-Type': 'application/json', 'Accept': 'application/json'}
            if auth:
                headers['Authorization'] = 'Bearer local-smoke-test-token'
            request = urllib.request.Request(endpoint, data, headers)
            try:
                with urllib.request.urlopen(request, timeout=10) as response:
                    return response.status, json.load(response)
            except urllib.error.HTTPError as error:
                return error.code, error.read().decode()

        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise AssertionError(f'CLI exited: {proc.stderr.read()}')
                try:
                    status, _ = rpc('ping')
                    if status == 200:
                        break
                except urllib.error.URLError:
                    time.sleep(0.05)
            else:
                raise AssertionError('MCP listener did not start')

            assert rpc('ping', auth=False)[0] == 401
            assert rpc('initialize', {'protocolVersion': '2025-06-18'})[1]['result']['protocolVersion'] == '2025-06-18'
            tools = rpc('tools/list')[1]['result']['tools']
            required_tools = {'search_history', 'list_flows', 'get_flow', 'get_flow_bytes',
                              'get_sitemap', 'list_findings', 'get_scope',
                              'get_websocket_frame_bytes', 'send_request',
                              'oast_generate_payload', 'oast_get_interactions', 'send_race_group',
                              'get_tamper_script', 'set_tamper_script',
                              'add_scope_rule', 'configure_proxy', 'start_intruder_attack',
                              'get_intruder_results', 'get_intruder_flow', 'intruder_stop', 'compare_flows', 'decode_jwt',
                              'export_scan_report', 'list_organizer_items', 'add_to_organizer', 'list_rules',
                              'add_rule', 'manage_session_rules', 'intercept_control', 'get_session_state', 'set_cookie_jar', 'send_websocket_frame',
                              'run_auth_compare', 'jwt_attack_variants',
                              'import_openapi', 'import_graphql', 'run_session_macro',
                              'jwt_sign', 'jwt_verify', 'grep_flows', 'extract_attack_surface',
                              'browser_verify', 'transform_data',
                              'start_crawl_task', 'control_crawl_task', 'get_crawl_entries',
                              'start_discovery_task', 'control_discovery_task', 'get_discovery_entries',
                              'search_wordlists', 'run_passive_audit', 'start_active_scan',
                              'start_site_scan', 'control_scan', 'get_scan_traffic',
                              'manage_bchecks', 'control_intruder_run', 'filter_intruder_results',
                              'oast_poll', 'set_tamper_enabled', 'extract_target_discovery', 'sequencer_analyze'}
            assert len(tools) == 73, len(tools)
            assert required_tools <= {tool['name'] for tool in tools}
            for bridge in ('vexar-cli-linux-amd64', 'vexar-linux-amd64'):
                request_lines = '\n'.join(json.dumps({'jsonrpc': '2.0', 'id': index, 'method': method, 'params': {}})
                                          for index, method in enumerate(('initialize', 'tools/list'), 1)) + '\n'
                bridge_run = subprocess.run([str(ROOT / 'dist-release' / bridge), 'mcp-stdio'],
                                            input=request_lines, capture_output=True, text=True, timeout=10,
                                            env={**os.environ, 'VEXAR_DATA_DIR': temp})
                assert bridge_run.returncode == 0, (bridge, bridge_run.stderr)
                replies = [json.loads(line) for line in bridge_run.stdout.splitlines()]
                assert len(replies) == 2 and len(replies[1]['result']['tools']) == 73, (bridge, replies)

            conn = http.client.HTTPConnection('127.0.0.1', proxy_port, timeout=10)
            conn.request('GET', f'http://127.0.0.1:{target.server_port}/before?q=seed', headers={
                'Host': f'127.0.0.1:{target.server_port}', 'Cookie': 'session=real-request-secret'
            })
            response = conn.getresponse()
            assert response.status == 200 and b'before' in response.read()
            conn.close()

            def call(name, args=None):
                result = rpc('tools/call', {'name': name, 'arguments': args or {}})[1]
                assert 'error' not in result, result
                content = result['result']
                assert not content.get('isError'), (name, content)
                return content['content'][0]['text']

            flows = call('list_flows')
            assert '#1 GET' in flows, flows
            details = call('get_flow', {'id': 1})
            assert 'real-request-secret' in details and 'real-response-secret' in details, details
            byte_result = rpc('tools/call', {'name': 'get_flow_bytes', 'arguments': {'id': 1, 'part': 'request', 'limit': 4096}})[1]['result']
            raw_request = base64.b64decode(byte_result['structuredContent']['data_base64'])
            assert b'real-request-secret' in raw_request, raw_request
            assert '127.0.0.1' in call('get_scope')
            site_map = call('get_sitemap')
            assert 'before' in site_map, site_map
            assert 'Created Repeater tab #1' in call('create_repeater_tab', {'from_flow_id': 1})
            assert '#1' in call('list_repeater_tabs')
            raw = f'GET /after HTTP/1.1\r\nHost: 127.0.0.1:{target.server_port}\r\n\r\n'
            call('update_repeater_request', {'id': 1, 'raw': raw})
            assert 'target received /after' in call('send_repeater_tab', {'id': 1})
            assert 'real-response-secret' in call('get_repeater_tab', {'id': 1})
            assert 'No WebSocket sessions' in call('list_websocket_sessions')
            with socket.create_connection(('127.0.0.1', proxy_port), timeout=5) as ws:
                ws.settimeout(5)
                ws.sendall((f'GET http://127.0.0.1:{target.server_port}/ws HTTP/1.1\r\n'
                            f'Host: 127.0.0.1:{target.server_port}\r\nUpgrade: websocket\r\n'
                            'Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n'
                            'Sec-WebSocket-Version: 13\r\n\r\n').encode())
                assert b'101 Switching Protocols' in ws.recv(4096)
                time.sleep(0.1)
            sessions = call('list_websocket_sessions')
            assert '/ws' in sessions, sessions
            session_id = int(re.search(r'#(\d+)', sessions).group(1))
            assert 'hello' in call('get_websocket_frames', {'session_id': session_id})
            assert 'recorded' in call('add_finding', {'severity': 'low', 'title': 'Smoke finding', 'detail': 'Local fixture evidence', 'flow_id': 1}).lower()
            assert 'Smoke finding' in call('list_findings')
            assert 'confirmed' in call('set_finding_status', {'id': 1, 'status': 'confirmed'})
            assert 'flow #1' in call('annotate_flow', {'id': 1, 'comment': 'smoke', 'highlight': 'blue'}).lower()
            assert 'target received /mcp' in call('send_request', {'scheme': 'http', 'raw': f'GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{target.server_port}\r\n\r\n', 'compare_to_flow_id': 1})
            assert 'flow #1' in call('grep_flows', {'pattern': 'target received'}).lower()
            assert '[query] q' in call('extract_attack_surface', {'flow_id': 1}).lower()
            assert 'hello' == call('transform_data', {'input': 'hello', 'ops': ['base64url_encode', 'base64url_decode']})
            assert 'intercept status:' in call('intercept_control', {'action': 'status'}).lower()
            assert 'proxy running=' in call('configure_proxy').lower()
            assert 'started sniper intruder attack' in call('start_intruder_attack', {'from_flow_id': 1, 'selections': ['q=seed'], 'specs': [{'list': ['one', 'two']}]}).lower()
            time.sleep(0.15)
            assert 'total results' in call('get_intruder_results', {'limit': 10}).lower()
            assert 'target received' in call('get_intruder_flow', {'index': 0}).lower()
            print('PASS: packaged CLI proxy, both stdio bridges, MCP authentication/version, 72 focused tools, surface mining, wire options, and multi-run Intruder')
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            target.shutdown()


if __name__ == '__main__':
    main()
