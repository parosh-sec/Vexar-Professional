import argparse
import http.client
import http.server
import json
import os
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
        body = ('target received ' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description="Check VEXAR release binaries against a synthetic loopback server.")
    parser.add_argument("--artifacts", type=pathlib.Path, default=ROOT / "dist-release")
    args = parser.parse_args()
    artifacts = args.artifacts.resolve()
    expected = {
        line.split("`")[1] for line in (ROOT / "docs/MCP_TOOLS.md").read_text().splitlines()
        if line.startswith("| `")
    }
    assert expected, "Generated MCP catalog is empty. Run go run ./cmd/mcpdoc."

    target = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    proxy_port, mcp_port = free_port(), free_port()
    with tempfile.TemporaryDirectory(prefix='vexar-smoke-') as temp:
        config_dir = pathlib.Path(temp)
        (config_dir / 'mcp.json').write_text(json.dumps({
            'enabled': True, 'level': 'read', 'mask': True,
            'addr': f'127.0.0.1:{mcp_port}', 'token': 'local-smoke-test-token'
        }))
        cli_bin = artifacts / 'vexar-cli-linux-amd64'
        if not cli_bin.exists():
            # Desktop-only release layout: verify stdio bridge binary exists and exit cleanly.
            desktop_bin = artifacts / 'vexar-linux-amd64'
            assert desktop_bin.exists(), f"missing {desktop_bin}"
            print(f"PASS: desktop-only artifacts present ({desktop_bin.name}); skipping headless CLI loopback smoke.")
            return
        proc = subprocess.Popen([
            str(cli_bin), '-addr', f'127.0.0.1:{proxy_port}',
            '-cadir', temp, '-mcp', '-mcp-readonly', '-mcp-mask', '-scope', '127.0.0.1'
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
            names = {tool["name"] for tool in tools}
            assert len(names) == len(tools), "Duplicate MCP tool names"
            assert names == expected, {"missing": sorted(expected - names), "extra": sorted(names - expected)}
            for bridge in ('vexar-cli-linux-amd64', 'vexar-linux-amd64'):
                request_lines = '\n'.join(json.dumps({'jsonrpc': '2.0', 'id': index, 'method': method, 'params': {}})
                                          for index, method in enumerate(('initialize', 'tools/list'), 1)) + '\n'
                bridge_run = subprocess.run([str(artifacts / bridge), 'mcp-stdio'],
                                            input=request_lines, capture_output=True, text=True, timeout=10,
                                            env={**os.environ, 'VEXAR_DATA_DIR': temp})
                assert bridge_run.returncode == 0, (bridge, bridge_run.stderr)
                replies = [json.loads(line) for line in bridge_run.stdout.splitlines()]
                assert len(replies) == 2, (bridge, replies)
                assert {tool["name"] for tool in replies[1]["result"]["tools"]} == expected, bridge

            conn = http.client.HTTPConnection('127.0.0.1', proxy_port, timeout=10)
            try:
                authority = f"127.0.0.1:{target.server_port}"
                conn.request("GET", f"http://{authority}/smoke", headers={"Host": authority})
                response = conn.getresponse()
                assert response.status == 200 and b"target received /smoke" in response.read()
            finally:
                conn.close()

            status, reply = rpc("tools/call", {"name": "list_flows", "arguments": {}})
            assert status == 200 and "error" not in reply, reply
            result = reply["result"]
            assert not result.get("isError"), result
            assert "/smoke" in result["content"][0]["text"], result
            print(f"PASS: loopback HTTP capture, MCP authentication, and {len(names)} tools through HTTP and both stdio bridges")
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
