#!/bin/sh
# Установка официального стабильного sing-box (SagerNet) .deb с GitHub releases.
# Имена ассетов: sing-box_<version>_linux_<arch>.deb; sha256 берётся из GitHub API.
# Использование: sudo sh scripts/install-singbox.sh [версия]
set -eu
VERSION="${1:-latest}"
ARCH="$(dpkg --print-architecture)"
case "$ARCH" in
  amd64) SBARCH="amd64" ;;
  arm64) SBARCH="arm64" ;;
  armhf) SBARCH="armhf" ;;
  *) echo "Неподдерживаемая архитектура: $ARCH" >&2; exit 1 ;;
esac

API="https://api.github.com/repos/SagerNet/sing-box/releases/latest"
if [ "$VERSION" != "latest" ]; then
  API="https://api.github.com/repos/SagerNet/sing-box/releases/tags/v${VERSION}"
fi
JSON="$(mktemp)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP" "$JSON"' EXIT
curl -fsSL -o "$JSON" "$API"

VERSION="$(python3 - "$JSON" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(d["tag_name"].lstrip("v"))
PY
)"
ASSET="sing-box_${VERSION}_linux_${SBARCH}.deb"
URL="https://github.com/SagerNet/sing-box/releases/download/v${VERSION}/${ASSET}"
DIGEST="$(python3 - "$JSON" "$ASSET" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for a in d.get("assets", []):
    if a.get("name") == sys.argv[2]:
        print((a.get("digest") or "").replace("sha256:", ""))
        break
PY
)"

echo "Скачивание $URL"
curl -fsSL -o "$TMP/$ASSET" "$URL"
if [ -n "$DIGEST" ]; then
  echo "$DIGEST  $TMP/$ASSET" | sha256sum -c -
else
  echo "ВНИМАНИЕ: GitHub API не вернул sha256; проверьте пакет вручную" >&2
fi
apt-get install -y "$TMP/$ASSET"
sing-box version
echo "sing-box ${VERSION} установлен"
