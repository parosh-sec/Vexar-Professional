#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-v1.0.0}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist-release"

echo "==> Packaging VEXAR Professional ${VERSION}..."

rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}/pkg-gui/assets" "${DIST_DIR}/pkg-cli" "${DIST_DIR}/pkg-ext"

# 1. Desktop GUI Archive
echo "--> Packaging GUI application..."
cp "${ROOT_DIR}/desktop/build/bin/vexar" "${DIST_DIR}/pkg-gui/"
cp "${ROOT_DIR}/vexar.desktop" "${DIST_DIR}/pkg-gui/"
cp "${ROOT_DIR}/assets/logo.svg" "${DIST_DIR}/pkg-gui/assets/"
cp "${ROOT_DIR}/README.md" "${DIST_DIR}/pkg-gui/"
(cd "${DIST_DIR}/pkg-gui" && tar -czf "${DIST_DIR}/vexar-${VERSION}-linux-amd64.tar.gz" *)

# 2. CLI Tool Archive
echo "--> Packaging CLI tool..."
cp "${ROOT_DIR}/vexar-cli" "${DIST_DIR}/pkg-cli/vexar"
cp "${ROOT_DIR}/README.md" "${DIST_DIR}/pkg-cli/"
(cd "${DIST_DIR}/pkg-cli" && tar -czf "${DIST_DIR}/vexar-cli-${VERSION}-linux-amd64.tar.gz" *)

# 3. Browser Extension Archive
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

# 4. Generate SHA256 Checksums
echo "--> Generating checksums.txt..."
(cd "${DIST_DIR}" && sha256sum *.tar.gz *.zip > checksums.txt)

echo "==> Successfully created release packages in ${DIST_DIR}:"
ls -lh "${DIST_DIR}"
echo ""
cat "${DIST_DIR}/checksums.txt"
