#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-v1.0.0}"
VER_NUM="${VERSION#v}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist-release"

echo "==> Packaging VEXAR Professional ${VERSION}..."

rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}/pkg-gui/assets" "${DIST_DIR}/pkg-cli" "${DIST_DIR}/pkg-ext"

# 1. Direct Standalone Binaries (Convenient 1-click downloads)
echo "--> Packaging direct standalone executables..."
cp "${ROOT_DIR}/desktop/build/bin/vexar" "${DIST_DIR}/vexar-linux-amd64"
cp "${ROOT_DIR}/vexar-cli" "${DIST_DIR}/vexar-cli-linux-amd64"
chmod +x "${DIST_DIR}/vexar-linux-amd64" "${DIST_DIR}/vexar-cli-linux-amd64"

# 2. Debian / Ubuntu / Kali Package (.deb)
echo "--> Building Debian package (.deb)..."
DEB_DIR="${DIST_DIR}/deb-build"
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
Depends: libgtk-3-0, libwebkit2gtk-4.1-0 | libwebkit2gtk-4.0-37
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
cp "${ROOT_DIR}/README.md" "${DEB_DIR}/usr/share/doc/vexar/"

dpkg-deb --build --root-owner-group "${DEB_DIR}" "${DIST_DIR}/vexar_${VER_NUM}_amd64.deb"
rm -rf "${DEB_DIR}"

# 3. Desktop GUI Archive (.tar.gz)
echo "--> Packaging GUI tarball application..."
cp "${ROOT_DIR}/desktop/build/bin/vexar" "${DIST_DIR}/pkg-gui/"
cp "${ROOT_DIR}/vexar.desktop" "${DIST_DIR}/pkg-gui/"
cp "${ROOT_DIR}/assets/logo.svg" "${DIST_DIR}/pkg-gui/assets/"
cp "${ROOT_DIR}/README.md" "${DIST_DIR}/pkg-gui/"
(cd "${DIST_DIR}/pkg-gui" && tar -czf "${DIST_DIR}/vexar-${VERSION}-linux-amd64.tar.gz" *)

# 4. CLI Tool Archive (.tar.gz)
echo "--> Packaging CLI tarball tool..."
cp "${ROOT_DIR}/vexar-cli" "${DIST_DIR}/pkg-cli/vexar"
cp "${ROOT_DIR}/README.md" "${DIST_DIR}/pkg-cli/"
(cd "${DIST_DIR}/pkg-cli" && tar -czf "${DIST_DIR}/vexar-cli-${VERSION}-linux-amd64.tar.gz" *)

# 5. Browser Extension Archive (.zip)
echo "--> Packaging Browser Extension..."
cp -r "${ROOT_DIR}/extension/manifest.json" \
      "${ROOT_DIR}/extension/background.js" \
      "${ROOT_DIR}/extension/popup.html" \
      "${ROOT_DIR}/extension/popup.js" \
      "${ROOT_DIR}/extension/popup.css" \
      "${ROOT_DIR}/extension/icons" \
      "${ROOT_DIR}/extension/lib" \
      "${DIST_DIR}/pkg-ext/"
(cd "${DIST_DIR}/pkg-ext" && zip -qr "${DIST_DIR}/vexar-extension-${VERSION}.zip" *)

# Clean temporary folders
rm -rf "${DIST_DIR}/pkg-gui" "${DIST_DIR}/pkg-cli" "${DIST_DIR}/pkg-ext"

# 6. Generate SHA256 Checksums
echo "--> Generating checksums.txt..."
(cd "${DIST_DIR}" && sha256sum vexar-linux-amd64 vexar-cli-linux-amd64 *.deb *.tar.gz *.zip > checksums.txt)

echo "==> Successfully created release packages in ${DIST_DIR}:"
ls -lh "${DIST_DIR}"
echo ""
cat "${DIST_DIR}/checksums.txt"
