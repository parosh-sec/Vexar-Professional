#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
BENCH_DIR="$(mktemp -d)"
trap 'rm -rf "${BENCH_DIR}"' EXIT

echo "==> Running VEXAR performance & footprint regression checks..."
go build -trimpath -ldflags="-s -w" -o "${BENCH_DIR}/vexar-cli" ./cmd/vexar
CLI_BYTES=$(stat -c '%s' "${BENCH_DIR}/vexar-cli")
CLI_MIB=$((CLI_BYTES / 1024 / 1024))
echo "CLI binary size (stripped): ${CLI_MIB} MiB ($CLI_BYTES bytes)"
if [ "$CLI_BYTES" -gt $((32 * 1024 * 1024)) ]; then
  echo "FAIL: CLI stripped binary exceeds 32 MiB gate"
  exit 1
fi

python3 - "${BENCH_DIR}/vexar-cli" <<'PY'
import subprocess, sys, time, tempfile, socket

with tempfile.TemporaryDirectory() as td, socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    t0 = time.monotonic()
    p = subprocess.Popen([sys.argv[1], "-addr", f"127.0.0.1:{port}", "-cadir", td],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        t_ready = None
        for _ in range(200):
            if p.poll() is not None:
                raise AssertionError(p.stderr.read().decode(errors="replace"))
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    t_ready = (time.monotonic() - t0) * 1000
                    break
            except OSError:
                time.sleep(0.01)
        assert t_ready is not None, "CLI failed to listen"
        with open(f"/proc/{p.pid}/status") as f:
            rss_kb = next(int(line.split()[1]) for line in f if line.startswith("VmRSS:"))
        print(f"CLI cold startup: {t_ready:.1f} ms | Idle VmRSS: {rss_kb} KiB")
        assert t_ready <= 100.0, f"CLI cold startup exceeded gate: {t_ready:.1f} ms"
        assert rss_kb <= 32768, f"Idle VmRSS exceeded 32 MiB gate: {rss_kb} KiB"
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()

PY

HIST_OUT=$(go test -run=^$ -bench=BenchmarkListPageLargeHistory/100000 -benchmem ./internal/history)
echo "$HIST_OUT"
python3 - "$HIST_OUT" <<'PY'
import re, sys
out = sys.argv[1]
m = re.search(r"BenchmarkListPageLargeHistory/100000-\d+\s+\d+\s+([\d.]+)\s+ns/op", out)
assert m, f"Missing ListPage/100000 benchmark output:\n{out}"
ms = float(m.group(1)) / 1e6
print(f"ListPage/100000: {ms:.2f} ms/op")
assert ms <= 6.0, f"ListPage/100000 exceeded 6 ms gate: {ms:.2f} ms"
PY

FTS_OUT=$(go test -run=^$ -bench=BenchmarkFTS5LargeHistory -benchtime=3x ./internal/storage)
echo "$FTS_OUT"
python3 - "$FTS_OUT" <<'PY'
import re, sys
out = sys.argv[1]
m = re.search(r"BenchmarkFTS5LargeHistory-\d+\s+\d+\s+([\d.]+)\s+ns/op", out)
assert m, f"Missing BenchmarkFTS5LargeHistory output:\n{out}"
ms = float(m.group(1)) / 1e6
print(f"FTS5 100k query: {ms:.2f} ms/op")
assert ms <= 25.0, f"FTS5 100k query exceeded 25 ms gate: {ms:.2f} ms"
PY

echo "==> Checking Vite frontend bundle size (gzip & raw JS+CSS)..."
(cd desktop/frontend && npm run build)
python3 - <<'PY'
import pathlib, gzip
assets = pathlib.Path("desktop/frontend/dist/assets")
raw_total = sum(p.stat().st_size for p in assets.iterdir() if p.suffix in (".js", ".css"))
gz_total = sum(len(gzip.compress(p.read_bytes())) for p in assets.iterdir() if p.suffix in (".js", ".css"))
max_chunk = max((p.stat().st_size for p in assets.iterdir() if p.suffix == ".js"), default=0)
print(f"Frontend assets raw={raw_total/1024:.1f} KiB gzip={gz_total/1024:.1f} KiB max_js_chunk={max_chunk/1024:.1f} KiB")
assert raw_total <= 1050 * 1024, f"Raw JS+CSS assets exceeded budget: {raw_total/1024:.1f} KiB"
assert max_chunk <= 500 * 1024, f"Largest JS chunk exceeded 500 KiB limit: {max_chunk/1024:.1f} KiB"
PY
