# VEXAR Professional v1.0.3 — Advanced Active Scan Options, Job Management & Traffic Analytics

**VEXAR Professional v1.0.3** is a major feature update delivering granular Active Scan job controls, background scan management, real-time traffic analytics, redesigned History search and filtering with pagination, and deep in-message finding utilities.

---

### Key Highlights & What's New

#### 1. Advanced Active Scanner & Background Job Management
* **Configurable Active Scanning**:
  * Fine-grained scan controls: custom concurrency threads, request timeouts, and attack intensity presets.
  * Targeted vulnerability profile selection (SQLi, XSS, SSRF, Path Traversal, Command Injection, Header Injection).
* **Scan Job Queue & Activity Center**:
  * Track active and historical scan jobs with live progress bars, request throughput rates, and real-time finding counters.
  * Native job management controls: pause, resume, cancel, and clear scan jobs on the fly.
  * Direct deep-linking from scan findings to the exact offending HTTP request/response flows.

#### 2. Redesigned Proxy History with Pagination & Fast Filters
* **High-Throughput Table Pagination**:
  * Paginated table rendering handling tens of thousands of captured flows smoothly without UI frame drops.
  * Configurable page sizes (25, 50, 100, 250, 500) and instant jump-to-page navigation.
* **Collapsible Filter Drawer & Quick Chips**:
  * One-click filter chips for HTTP status classes (`2xx`, `3xx`, `4xx`, `5xx`) and MIME types (`JSON`, `HTML`, `Scripts`, `Media`).
  * Advanced search engine with regex support, path prefixes, header matching, and status code ranges.
* **Traffic Metrics Dashboard**:
  * Live status bar metrics displaying total requests, bandwidth consumed, error rates, and average response latency.

#### 3. Intruder Metrics & Advanced Result Sorting
* **Intruder Attack Analytics**:
  * Live attack metrics showing total payloads dispatched, completion percentage, request errors, and HTTP status distribution.
* **Multi-Column Sorting**:
  * Sort attack results by response time, content length, status code, or payload value to instantly isolate anomalies and race condition winners.

#### 4. Raw Message Inspector Search & Finding Utility
* **Integrated Find Bar**:
  * Press `Ctrl+F` inside raw request/response viewers to highlight keywords, headers, tokens, and payloads.
  * Case-sensitive and regex search options with match counters and next/previous jump shortcuts.

#### 5. Stability, MCP & Performance Enhancements
* Fully updated Model Context Protocol (MCP) suite with 18 tools and automated background scan orchestration.
* Optimized memory footprint during high-volume traffic capture and sustained Intruder fuzzing sessions.
* Zero-dependency native Linux Debian packaging and standalone binaries verified via automated release smoke testing.

---

### Release Binaries & Packages

| Asset File | Package Type | Platform / Architecture | Description |
| :--- | :--- | :--- | :--- |
| **`vexar_1.0.3_amd64.deb`** | Debian Package | Linux `x86_64` (Ubuntu / Debian / Kali) | System package installer with desktop launcher and app icon |
| **`vexar-linux-amd64`** | Standalone Executable | Linux `x86_64` | 1-click standalone desktop application (no installation needed) |
| **`vexar-cli-linux-amd64`** | Standalone Executable | Linux `x86_64` | Headless intercepting proxy CLI, scanner & MCP daemon |
| **`vexar-v1.0.3-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Full GUI bundle containing desktop launcher and icon assets |
| **`vexar-cli-v1.0.3-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Standalone CLI tool bundle |
| **`vexar-extension-v1.0.3.zip`** | Zip Archive | All Platforms (Chromium) | Companion browser extension (Manifest v3) |
| **`checksums.txt`** | Text File | — | Official SHA256 integrity checksums |

---

### SHA256 Checksums

```text
5679b41253427dd1ece2181b3c6a18d9bc0ec3bd3135c461232a34d1145a4e11  vexar-linux-amd64
70a5a2c9af7ef0acdc4dee8167f7518713500f9ed7fa0e12e36ee02d8b4591c4  vexar-cli-linux-amd64
3214133c76793e70a8df1766a6bd96f4fb2730a28e9a6a4dd7c00c1f2f3f59fe  vexar_1.0.3_amd64.deb
d893360a42057a8c3de17c8c0e2ca49135b0ceeedc659ac12b0c9ef718b55e1f  vexar-cli-v1.0.3-linux-amd64.tar.gz
17fbc848c522dd655b5521f1a0ec83f82c91bbcb77b12f4f690d868658966431  vexar-v1.0.3-linux-amd64.tar.gz
ae99b1121fde729570f920aa41c1ffe4dab146a51fa8940dc8fd9f4934f63b22  vexar-extension-v1.0.3.zip
```

---

### Quick Start Instructions

#### 1. Debian / Ubuntu / Kali Linux (`.deb`)
```bash
sudo apt install ./vexar_1.0.3_amd64.deb
vexar
```

#### 2. Standalone Portable Binary (Zero Setup)
```bash
chmod +x vexar-linux-amd64
./vexar-linux-amd64
```

#### 3. Headless Intercepting Proxy & MCP Daemon
```bash
chmod +x vexar-cli-linux-amd64
./vexar-cli-linux-amd64 -addr 127.0.0.1:8080 -mcp -scope "target.local"
```
