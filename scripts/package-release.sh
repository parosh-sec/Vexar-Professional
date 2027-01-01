#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-v2.7.4}"
VER_NUM="${VERSION#v}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist-release"
STAGE_DIR="$(mktemp -d "${ROOT_DIR}/.dist-staging.XXXXXX")"
trap 'rm -rf "${STAGE_DIR}"' EXIT

if [[ ! -x "${ROOT_DIR}/desktop/build/bin/vexar" ]]; then
  echo "error: missing executable ${ROOT_DIR}/desktop/build/bin/vexar" >&2
  exit 1
fi

echo "==> Packaging VEXAR Professional ${VERSION} (desktop-only)..."

mkdir -p "${STAGE_DIR}/pkg-ext"

# 1. Standalone Linux x64 desktop binary (includes built-in mcp-stdio bridge)
echo "--> Packaging standalone Linux desktop binary..."
cp "${ROOT_DIR}/desktop/build/bin/vexar" "${STAGE_DIR}/vexar-linux-amd64"
chmod +x "${STAGE_DIR}/vexar-linux-amd64"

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
 repeater, intruder, passive findings, and cryptographic workbench
 designed for professional penetration testers and security researchers.
Homepage: https://github.com/parosh-sec/Vexar-Professional
EOF

cp "${ROOT_DIR}/desktop/build/bin/vexar" "${DEB_DIR}/usr/bin/vexar"
chmod +x "${DEB_DIR}/usr/bin/vexar"

cp "${ROOT_DIR}/desktop/build/linux/vexar.desktop" "${DEB_DIR}/usr/share/applications/vexar.desktop"
cp "${ROOT_DIR}/assets/logo.svg" "${DEB_DIR}/usr/share/icons/hicolor/scalable/apps/vexar.svg"
cp -R "${ROOT_DIR}/README.md" "${ROOT_DIR}/LICENSE" "${ROOT_DIR}/RELEASE_NOTES.md" "${ROOT_DIR}/docs" "${ROOT_DIR}/assets" "${DEB_DIR}/usr/share/doc/vexar/"

dpkg-deb --build --root-owner-group "${DEB_DIR}" "${STAGE_DIR}/vexar_${VER_NUM}_amd64.deb"
rm -rf "${DEB_DIR}"

# 3. Standalone Windows x64 desktop binary (includes built-in mcp-stdio bridge)
if [[ -f "${ROOT_DIR}/desktop/build/bin/vexar-windows-amd64.exe" ]]; then
  echo "--> Copying existing Windows desktop binary..."
  cp "${ROOT_DIR}/desktop/build/bin/vexar-windows-amd64.exe" "${STAGE_DIR}/vexar-windows-amd64.exe"
elif [[ "${SKIP_WINDOWS:-0}" != "1" ]] && command -v wails >/dev/null 2>&1; then
  echo "--> Cross-compiling Windows x64 desktop binary..."
  (cd "${ROOT_DIR}/desktop" && wails build -s -platform windows/amd64 -o vexar-windows-amd64.exe)
  mv "${ROOT_DIR}/desktop/build/bin/vexar-windows-amd64.exe" "${STAGE_DIR}/vexar-windows-amd64.exe"
fi

# 4. Browser Extension Archive (.zip)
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
rm -rf "${STAGE_DIR}/pkg-ext"

# 5. Generate & Verify SHA256 Checksums before promoting to dist-release
echo "--> Generating and verifying checksums.txt..."
FILES=(
  "vexar-linux-amd64"
  "vexar_${VER_NUM}_amd64.deb"
  "vexar-extension-${VERSION}.zip"
)
if [[ -f "${STAGE_DIR}/vexar-windows-amd64.exe" ]]; then
  FILES+=("vexar-windows-amd64.exe")
fi
(cd "${STAGE_DIR}" && sha256sum "${FILES[@]}" > checksums.txt && sha256sum -c checksums.txt)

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
