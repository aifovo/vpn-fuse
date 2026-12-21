#!/bin/sh
# Package the installer and the files it needs. Run from the repository root:
#   ./scripts/build-release.sh
set -eu
PATH=/usr/bin:/bin
HERE=$(cd "$(dirname "$0")/.." && pwd)
VERSION=0.1.1
DIST="$HERE/dist"
ARCHIVE="VPNFuse-$VERSION.zip"

mkdir -p "$DIST"
STAGE=$(mktemp -d "$DIST/.release.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
trap 'exit 1' HUP INT TERM

cd "$HERE"
zip -q -X -MM "$STAGE/$ARCHIVE" \
	install.sh bin/ks-apply bin/vpnfuse lib/policy.py lib/statecli.py \
	Sources/MenuApp/main.swift \
	Sources/MenuApp/Resources/AppIcon.icns \
	Sources/MenuApp/Resources/ShieldActive.png \
	Sources/MenuApp/Resources/ShieldActive@2x.png \
	Sources/MenuApp/Resources/ShieldInactive.png \
	Sources/MenuApp/Resources/ShieldInactive@2x.png \
	Sources/MenuApp/Resources/ShieldError.png \
	Sources/MenuApp/Resources/ShieldError@2x.png \
	README.md README.ru.md LICENSE SECURITY.md SECURITY.ru.md \
	docs/screenshots/menu-en.png docs/screenshots/menu-ru.png

mv -f "$STAGE/$ARCHIVE" "$DIST/$ARCHIVE"
echo "$DIST/$ARCHIVE"
