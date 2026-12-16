#!/bin/sh
# Сборка .deb БЕЗ установки в систему (dpkg-deb --build staging-дерева).
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/pyproject.toml" | head -1)"
STAGE="$ROOT/dist/nexus-vpn_${VERSION}_all"
rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" \
         "$STAGE/usr/lib/nexus" \
         "$STAGE/usr/bin" \
         "$STAGE/usr/lib/systemd/system" \
         "$STAGE/usr/share/applications" \
         "$STAGE/etc/xdg/autostart" \
         "$STAGE/usr/share/doc/nexus-vpn"

cp -r "$ROOT/src/nexus" "$STAGE/usr/lib/nexus/nexus"
find "$STAGE/usr/lib/nexus" -name __pycache__ -type d -prune -exec rm -rf {} +
cp "$ROOT/systemd/nexus-daemon.service" "$STAGE/usr/lib/systemd/system/"
cp "$ROOT/desktop/nexus-vpn.desktop" "$STAGE/usr/share/applications/"
cp "$ROOT/desktop/nexus-vpn-autostart.desktop" "$STAGE/etc/xdg/autostart/nexus-vpn.desktop"
cp "$ROOT/README.md" "$ROOT/LICENSE" "$STAGE/usr/share/doc/nexus-vpn/"
cp "$ROOT/scripts/install-singbox.sh" "$STAGE/usr/share/doc/nexus-vpn/install-singbox.sh"
mkdir -p "$STAGE/usr/share/doc/nexus-vpn/docs"
cp "$ROOT/docs/"*.md "$STAGE/usr/share/doc/nexus-vpn/docs/"

cp "$ROOT/scripts/nexus-preflight" "$STAGE/usr/bin/nexus-preflight"
chmod 0755 "$STAGE/usr/bin/nexus-preflight"

cat > "$STAGE/usr/bin/nexus-daemon" <<'EOF'
#!/bin/sh
export PYTHONPATH=/usr/lib/nexus
exec python3 -c "from nexus.daemon.main import main; raise SystemExit(main())" "$@"
EOF
cat > "$STAGE/usr/bin/nexus-gui" <<'EOF'
#!/bin/sh
export PYTHONPATH=/usr/lib/nexus
if ! python3 -c "import PySide6" 2>/dev/null && \
   ! python3 -c "import PyQt6" 2>/dev/null && \
   ! python3 -c "import PyQt5" 2>/dev/null; then
  echo "Nexus VPN: не установлены привязки Qt (PySide6/PyQt6/PyQt5)." >&2
  echo "Установите: sudo apt install python3-pyqt5" >&2
  exit 1
fi
exec python3 -c "from nexus.gui.app import main; raise SystemExit(main())" "$@"
EOF
cat > "$STAGE/usr/bin/nexus-admin" <<'EOF'
#!/bin/sh
export PYTHONPATH=/usr/lib/nexus
exec python3 -c "from nexus.admin import main; raise SystemExit(main())" "$@"
EOF
chmod 0755 "$STAGE/usr/bin/nexus-daemon" "$STAGE/usr/bin/nexus-gui" "$STAGE/usr/bin/nexus-admin"

# control: поля из packaging/debian/control + версия/размер.
{
  echo "Package: nexus-vpn"
  echo "Version: $VERSION"
  echo "Architecture: all"
  sed -n '/^Section:/p; /^Priority:/p; /^Maintainer:/p; /^Homepage:/p; /^Depends:/p; /^Description:/,$p' \
    "$ROOT/packaging/debian/control"
  echo "Installed-Size: $(du -sk "$STAGE" | cut -f1)"
} > "$STAGE/DEBIAN/control"
for f in postinst prerm postrm; do
  cp "$ROOT/packaging/debian/$f" "$STAGE/DEBIAN/$f"
  chmod 0755 "$STAGE/DEBIAN/$f"
done

# Владелец — root:root, независимо от uid сборщика; явные режимы.
find "$STAGE" -type d -exec chmod 0755 {} +
find "$STAGE" -type f -exec chmod 0644 {} +
chmod 0755 "$STAGE/usr/bin/nexus-daemon" "$STAGE/usr/bin/nexus-gui" \
           "$STAGE/usr/bin/nexus-admin" "$STAGE/usr/bin/nexus-preflight" \
           "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm" \
           "$STAGE/usr/share/doc/nexus-vpn/install-singbox.sh"

mkdir -p "$ROOT/dist"
dpkg-deb --root-owner-group --build "$STAGE" "$ROOT/dist/nexus-vpn_${VERSION}_all.deb"
echo "Собран: $ROOT/dist/nexus-vpn_${VERSION}_all.deb (установка НЕ выполнялась)"
dpkg-deb --contents "$ROOT/dist/nexus-vpn_${VERSION}_all.deb" > "$ROOT/dist/contents.txt"
head -40 "$ROOT/dist/contents.txt"
