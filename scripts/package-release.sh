#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-v2.5.2}"
VER_NUM="${VERSION#v}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist-release"
STAGE_DIR="$(mktemp -d "${ROOT_DIR}/.dist-staging.XXXXXX")"
trap 'rm -rf "${STAGE_DIR}"' EXIT

echo "--> Rebuilding CLI binary (vexar-cli)..."
(cd "${ROOT_DIR}" && go build -o "${ROOT_DIR}/vexar-cli" ./cmd/vexar)

if [[ ! -x "${ROOT_DIR}/desktop/build/bin/vexar" ]]; then
  echo "error: missing executable ${ROOT_DIR}/desktop/build/bin/vexar" >&2
  exit 1
fi
if [[ ! -x "${ROOT_DIR}/vexar-cli" ]]; then
  echo "error: missing executable ${ROOT_DIR}/vexar-cli" >&2
  exit 1
fi

echo "==> Packaging VEXAR Professional ${VERSION}..."

mkdir -p "${STAGE_DIR}/pkg-gui/assets" "${STAGE_DIR}/pkg-cli" "${STAGE_DIR}/pkg-ext"

# 1. Direct Standalone Binaries (Convenient 1-click downloads)
echo "--> Packaging direct standalone executables..."
cp "${ROOT_DIR}/desktop/build/bin/vexar" "${STAGE_DIR}/vexar-linux-amd64"
cp "${ROOT_DIR}/vexar-cli" "${STAGE_DIR}/vexar-cli-linux-amd64"
chmod +x "${STAGE_DIR}/vexar-linux-amd64" "${STAGE_DIR}/vexar-cli-linux-amd64"

WINDOWS_EXE="vexar-windows-amd64.exe"
windows_artifacts=()
if [[ -f "${ROOT_DIR}/desktop/build/bin/${WINDOWS_EXE}" ]]; then
  cp "${ROOT_DIR}/desktop/build/bin/${WINDOWS_EXE}" "${STAGE_DIR}/"
  windows_artifacts+=("${WINDOWS_EXE}")
fi

# 2. Debian / Ubuntu / Kali Package (.deb)
echo "--> Building Debian package (.deb)..."
DEB_DIR="${STAGE_DIR}/deb-build"
mkdir -p "${DEB_DIR}/DEBIAN" \
         "${DEB_DIR}/usr/bin" \
         "${DEB_DIR}/usr/share/applications" \
         "${DEB_DIR}/usr/share/icons/hicolor/scalable/apps" \
         "${DEB_DIR}/usr/share/doc/vexar"

cat << EOF > "${DEB_DIR}/DEBIAN/control"
Package: vexar
Version: ${VER_NUM}
Section: devel
Priority: optional
Architecture: amd64
Depends: libgtk-3-0, libwebkit2gtk-4.1-0
Maintainer: Cypher <cypher@rootsec.in>
Description: Enterprise Web Application Security Testing Suite & Proxy
 VEXAR Professional is a high-performance HTTP/HTTPS intercepting proxy,
 repeater, intruder, active scanner, and cryptographic testing workbench
 designed for professional penetration testers and security researchers.
Homepage: https://github.com/cypher-21/Vexar-Professional
EOF

cp "${ROOT_DIR}/desktop/build/bin/vexar" "${DEB_DIR}/usr/bin/vexar"
cp "${ROOT_DIR}/vexar-cli" "${DEB_DIR}/usr/bin/vexar-cli"
chmod +x "${DEB_DIR}/usr/bin/vexar" "${DEB_DIR}/usr/bin/vexar-cli"

cat << 'EOF' > "${DEB_DIR}/usr/share/applications/vexar.desktop"
[Desktop Entry]
Name=VEXAR Professional
Comment=Enterprise Web Application Security Testing Proxy & Workbench
GenericName=Intercepting Proxy & Security Scanner
Exec=vexar %u
TryExec=vexar
Icon=vexar
Terminal=false
Type=Application
Categories=Development;Security;Network;WebDevelopment;
Keywords=Security;Proxy;Vulnerability;Scanner;Repeater;Intruder;Decoder;HTTP;HTTPS;Intercept;
StartupNotify=true
StartupWMClass=vexar
EOF

cp "${ROOT_DIR}/assets/logo.svg" "${DEB_DIR}/usr/share/icons/hicolor/scalable/apps/vexar.svg"
cp "${ROOT_DIR}/README.md" "${ROOT_DIR}/LICENSE" "${DEB_DIR}/usr/share/doc/vexar/"

dpkg-deb --build --root-owner-group "${DEB_DIR}" "${STAGE_DIR}/vexar_${VER_NUM}_amd64.deb"
rm -rf "${DEB_DIR}"

# 3. Desktop GUI Archive (.tar.gz)
echo "--> Packaging GUI tarball application..."
cp "${ROOT_DIR}/desktop/build/bin/vexar" "${STAGE_DIR}/pkg-gui/"
cp "${ROOT_DIR}/desktop/build/linux/vexar.desktop" "${STAGE_DIR}/pkg-gui/"
cp "${ROOT_DIR}/assets/logo.svg" "${STAGE_DIR}/pkg-gui/assets/"
cp "${ROOT_DIR}/README.md" "${ROOT_DIR}/LICENSE" "${STAGE_DIR}/pkg-gui/"
(cd "${STAGE_DIR}/pkg-gui" && tar -czf "${STAGE_DIR}/vexar-${VERSION}-linux-amd64.tar.gz" vexar vexar.desktop assets README.md LICENSE)

# 4. CLI Tool Archive (.tar.gz)
echo "--> Packaging CLI tarball tool..."
cp "${ROOT_DIR}/vexar-cli" "${STAGE_DIR}/pkg-cli/vexar"
cp "${ROOT_DIR}/README.md" "${ROOT_DIR}/LICENSE" "${STAGE_DIR}/pkg-cli/"
(cd "${STAGE_DIR}/pkg-cli" && tar -czf "${STAGE_DIR}/vexar-cli-${VERSION}-linux-amd64.tar.gz" vexar README.md LICENSE)

# 5. Browser Extension Archive (.zip)
echo "--> Packaging Browser Extension..."
cp -r "${ROOT_DIR}/extension/manifest.json" \
      "${ROOT_DIR}/extension/background.js" \
      "${ROOT_DIR}/extension/popup.html" \
      "${ROOT_DIR}/extension/popup.js" \
      "${ROOT_DIR}/extension/popup.css" \
      "${ROOT_DIR}/extension/icons" \
      "${ROOT_DIR}/extension/lib" \
      "${STAGE_DIR}/pkg-ext/"
(cd "${STAGE_DIR}/pkg-ext" && zip -qr "${STAGE_DIR}/vexar-extension-${VERSION}.zip" manifest.json background.js popup.html popup.js popup.css icons lib)

# Clean temporary folders inside staging
rm -rf "${STAGE_DIR}/pkg-gui" "${STAGE_DIR}/pkg-cli" "${STAGE_DIR}/pkg-ext"

# 6. Generate & Verify SHA256 Checksums before promoting to dist-release
echo "--> Generating and verifying checksums.txt..."
(cd "${STAGE_DIR}" && sha256sum \
  vexar-linux-amd64 \
  vexar-cli-linux-amd64 \
  "vexar_${VER_NUM}_amd64.deb" \
  "vexar-cli-${VERSION}-linux-amd64.tar.gz" \
  "vexar-${VERSION}-linux-amd64.tar.gz" \
  "vexar-extension-${VERSION}.zip" "${windows_artifacts[@]}" > checksums.txt && sha256sum -c checksums.txt)

chmod 755 "${STAGE_DIR}"

# Atomically replace dist-release only after staging and checksums succeed
PREV_DIST="${ROOT_DIR}/.dist-release.old.$$"
if [[ -d "${DIST_DIR}" ]]; then
  mv "${DIST_DIR}" "${PREV_DIST}"
fi
mv "${STAGE_DIR}" "${DIST_DIR}"
rm -rf "${PREV_DIST}"

echo "==> Successfully created release packages in ${DIST_DIR}:"
ls -lh "${DIST_DIR}"
echo ""
cat "${DIST_DIR}/checksums.txt"
