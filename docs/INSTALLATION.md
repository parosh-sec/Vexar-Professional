# VEXAR Professional — Installation Guide

This guide covers the prerequisites, compilation, installation, desktop integration, and certificate setup for **VEXAR Professional** across Linux, macOS, and Windows.

---

## 1. Prerequisites

### Core Toolchains
- **Go**: 1.26 or newer for desktop and CLI builds ([golang.org](https://go.dev/dl/))
- **Node.js**: 20.19+ in the 20.x series, or 22.12+, with npm ([nodejs.org](https://nodejs.org/))
- **Wails v2 CLI**:
  ```bash
  go install github.com/wailsapp/wails/v2/cmd/wails@latest
  ```
  Ensure `$(go env GOPATH)/bin` is included in your system `PATH`:
  ```bash
  export PATH="$PATH:$(go env GOPATH)/bin"
  ```

---

### Operating System Dependencies

#### Linux (Debian, Ubuntu, Kali Linux, Parrot OS)
Install the required GTK3, WebKitGTK 4.1, and NSS development libraries:
```bash
sudo apt update
sudo apt install -y \
  build-essential \
  pkg-config \
  libgtk-3-dev \
  libwebkit2gtk-4.1-dev \
  libnss3-tools \
  ca-certificates
```

#### Linux (Arch Linux, Manjaro, EndeavourOS)
```bash
sudo pacman -Syu --needed \
  base-devel \
  pkgconf \
  gtk3 \
  webkit2gtk-4.1 \
  nss
```

#### Linux (Fedora, RHEL 9)
```bash
sudo dnf install -y \
  gcc \
  pkgconf-pkg-config \
  gtk3-devel \
  webkit2gtk4.1-devel \
  nss-tools
```

#### macOS (Apple Silicon M1/M2/M3/M4 & Intel)
1. Install Command Line Tools:
   ```bash
   xcode-select --install
   ```
2. Install Go and Node.js via Homebrew:
   ```bash
   brew install go node
   ```

#### Windows (Windows 10 / 11)
- Install **Microsoft Edge WebView2 Runtime** (pre-installed on modern Windows 10/11 installations).
- Install the Go and Node.js versions listed under Core Toolchains.

---

### Windows desktop

1. Open **vexar-windows-amd64.exe** on Windows 10 or 11 x64. For the local cross-build, the file is in **dist-release**.
2. Install the [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) if prompted.
3. Start a project and try the managed browser first. For HTTPS inspection in an external browser that uses Windows trust, export the VEXAR root certificate from **Settings → Certificates** and import it into **Current User → Trusted Root Certification Authorities**. Remove the certificate when you no longer need it. The app’s automatic trust installation is available on Linux and macOS.

To build the Windows executable from source, build the frontend first and run Wails from the desktop directory. These commands also work for the Linux-to-Windows cross-build with Wails v2.17.1.

```text
cd desktop/frontend
npm ci
npm run build
cd ..
wails build -platform windows/amd64 -s -skipbindings -m -nosyncgomod -trimpath -o vexar-windows-amd64.exe
```

The EXE is written to **desktop/build/bin**. The build is unsigned. Native Windows launch, HTTPS capture, and managed browser integration still need a Windows smoke test.

## 2. Building from Source

### Step 1: Clone the Repository
```bash
git clone https://github.com/cypher-21/Vexar-Professional.git
cd Vexar-Professional
```

### Step 2: Build the Desktop Application (GUI)
The Wails CLI builds the desktop frontend. On Linux with WebKitGTK 4.1, use:
```bash
cd desktop
wails build -tags webkit2_41 -clean
```
On macOS or Windows, run `wails build -clean` from `desktop/`. On Linux, the resulting executable is at:
```bash
desktop/build/bin/vexar
```

### Step 3: Build the Headless CLI Binary (Optional)
If you want to run VEXAR in a headless environment, inside Docker, or as a background service:
```bash
cd ..
go build -o vexar-cli ./cmd/vexar
```

---

## 3. Desktop Integration (Linux)

To integrate VEXAR Professional into your desktop application menu, application launcher, and system path:

1. Copy the executable to `/usr/local/bin`:
   ```bash
   sudo cp desktop/build/bin/vexar /usr/local/bin/vexar
   sudo cp vexar-cli /usr/local/bin/vexar-cli
   ```

2. Register the application icon:
   ```bash
   mkdir -p ~/.local/share/icons/hicolor/scalable/apps
   cp assets/logo.svg ~/.local/share/icons/hicolor/scalable/apps/vexar.svg
   ```

3. Install the desktop entry:
   ```bash
   cp vexar.desktop ~/.local/share/applications/
   update-desktop-database ~/.local/share/applications/
   ```

---

## 4. HTTPS Certificate Authority (CA) Setup

To intercept and inspect HTTPS traffic, client applications and browsers must trust the local **VEXAR Root Certificate Authority**.

### Option A: Dedicated Browser Profile (Zero System Modification)
Click **Open browser** in the top navigation bar of VEXAR.
VEXAR automatically launches an isolated Chromium-based browser session with:
- Proxy routed to `127.0.0.1:8080`.
- Custom certificate validation flags to trust the root CA without modifying your operating system or personal browser trust store.

---

### Option B: One-Click System Trust via GUI
1. Navigate to **CA / Settings → Root CA & Certificates**.
2. Click **Install on this system** (Linux) or **Install on this Mac** (macOS).
3. VEXAR will configure your local user NSS store (`~/.pki/nssdb`) and Firefox profiles automatically.

---

### Option C: Manual CLI Certificate Trust

#### Linux NSS Store (Chromium, Chrome, Brave, Edge):
```bash
mkdir -p $HOME/.pki/nssdb
certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "VEXAR Root CA" -i ~/.vexar/vexar-ca.crt
```

#### Linux System CA Bundle (curl, Python, system tools):
```bash
# Debian / Ubuntu / Kali
sudo cp ~/.vexar/vexar-ca.crt /usr/local/share/ca-certificates/vexar-ca.crt
sudo update-ca-certificates

# Fedora / Arch / RHEL
sudo cp ~/.vexar/vexar-ca.crt /etc/pki/ca-trust/source/anchors/
sudo update-ca-trust
```

#### macOS System Keychain:
```bash
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/.vexar/vexar-ca.crt
```

#### Manual Browser Import (Firefox):
1. In Firefox, open `about:preferences#privacy`.
2. Scroll down to **Security → Certificates** and click **View Certificates…**.
3. Under the **Authorities** tab, click **Import…**.
4. Select `~/.vexar/vexar-ca.crt`.
5. Check **Trust this CA to identify websites** and click **OK**.

---

## 5. Troubleshooting & FAQ

### Blank Screen / WebKitGTK Glitch on Linux
If you encounter a black screen on startup when running Wayland or proprietary graphics drivers:
VEXAR ships with hardware GPU compositing safeguards enabled by default:
- `linux.WebviewGpuPolicyNever`
- `WEBKIT_DISABLE_COMPOSITING_MODE=1`
- `WEBKIT_DISABLE_DMABUF_RENDERER=1`

If running manually in constrained shell environments:
```bash
WEBKIT_DISABLE_COMPOSITING_MODE=1 WEBKIT_DISABLE_DMABUF_RENDERER=1 ./desktop/build/bin/vexar
```

### Port 8080 Already in Use
If another service is occupying port 8080:
```bash
# Start CLI on alternative port:
./vexar -addr 127.0.0.1:8888

# Or in GUI:
# Modify the address input in the top bar before clicking "Start proxy".
```

### Resetting CA / Private Keys
To regenerate a brand new Root CA with fresh ECDSA keys:
1. Open **CA / Settings → Root CA & Certificates**.
2. Click **Regenerate CA**.
3. Re-install the new certificate into your browser or operating system.
