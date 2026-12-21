#!/bin/sh
# Install vpn-fuse. Run as root: sudo ./install.sh
# Uninstall: sudo ./install.sh --uninstall
#
# /etc/pf.conf is never modified. The daemon loads a copy of it with our anchor
# appended, so removing the tool means reloading the system file.
#
# With no known VPN server the switch stays unarmed: it must never block DHCP,
# the VPN handshake or the local network.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022

PREFIX=/Library/PrivilegedHelperTools
INSTALL_DIR="$PREFIX/vpnfuse"
SUPPORT="/Library/Application Support/VPNFuse"
ANCHOR=com.vpnfuse
PLIST=/Library/LaunchDaemons/com.vpnfuse.apply.plist
APP="/Applications/VPN Fuse.app"
LEGACY_DIR="/Applications/VPN Fuse"
SUDOERS=/etc/sudoers.d/vpnfuse
NEWSYSLOG=/etc/newsyslog.d/com.vpnfuse.conf
HERE=$(cd "$(dirname "$0")" && pwd)
TARGET_USER="${SUDO_USER:-$(stat -f %Su /dev/console)}"
CLI=/usr/local/bin/vpnfuse
OLD_CLI=/usr/local/bin/ksctl

[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }

cleanup_legacy() {
	# Previous name: remove its daemon, app, helper, rule and state.
	rm -f "$OLD_CLI" 2>/dev/null || true
	launchctl bootout system /Library/LaunchDaemons/com.vpnkillswitch.apply.plist 2>/dev/null || true
	launchctl bootout "gui/$(id -u "$TARGET_USER")" \
		"/Users/$TARGET_USER/Library/LaunchAgents/com.vpnkillswitch.menu.plist" 2>/dev/null || true
	rm -rf "/Applications/VPN Kill Switch.app" "/Applications/VPN Kill Switch" \
		"/Users/$TARGET_USER/Library/LaunchAgents/com.vpnkillswitch.menu.plist" \
		/Library/LaunchDaemons/com.vpnkillswitch.apply.plist \
		/Library/PrivilegedHelperTools/com.vpnkillswitch.apply \
		/Library/PrivilegedHelperTools/vpnkillswitch \
		"/Library/Application Support/VPNKillSwitch" \
		/etc/sudoers.d/vpn-killswitch
	rm -f "/Users/$TARGET_USER/Library/Logs/VPNKillSwitch.log"
	pfctl -a com.vpnkillswitch -F rules 2>/dev/null || true
}

cleanup_legacy

tunnel_route() {
	netstat -rn -f inet 2>/dev/null | awk '
		($1 == "default" || $1 == "0/1" || $1 == "128/1" || $1 == "0.0.0.0/0" || $1 == "0.0.0.0/1" || $1 == "128.0.0.0/1") && $4 ~ /^utun/ { found = 1 }
		END { exit(found ? 0 : 1) }
	'
}

rollback() {
	if [ "${VPNFUSE_LOCK_HELD:-0}" != "1" ]; then
		launchctl bootout system "$PLIST" 2>/dev/null || true
		mkdir -p "$SUPPORT" 2>/dev/null || true
		python3 "$HERE/lib/statecli.py" --state "$SUPPORT/state.json" lock-exec --timeout 60 /bin/sh "$HERE/install.sh" --rollback-internal "$*"
		rc=$?
		if [ "$rc" -ne 0 ]; then
			pfctl -a "$ANCHOR" -F rules 2>/dev/null || true
			pfctl -f /etc/pf.conf 2>/dev/null || true
		fi
		return "$rc"
	fi
	echo "rollback: $*" >&2
	# Unblock first: every later step may fail, and the machine must already be
	# reachable when it does.
	pfctl -a "$ANCHOR" -F rules 2>/dev/null || true
	pfctl -f /etc/pf.conf 2>/dev/null || true
	launchctl bootout system "$PLIST" 2>/dev/null || true
	killall VPNFuse 2>/dev/null || true
	rm -f "$PLIST" "$PREFIX/com.vpnfuse.apply" "$SUDOERS" 2>/dev/null || true
	rm -f "$NEWSYSLOG" 2>/dev/null || true
	rm -rf "$APP" "$LEGACY_DIR" "/Applications/VPN Fuse Unload.app" "/Applications/Выгрузить VPN Fuse.app" "/Applications/Остановить VPN Fuse.app" 2>/dev/null || true
	AGENT="/Users/$TARGET_USER/Library/LaunchAgents/com.vpnfuse.menu.plist"
	if [ -f "$AGENT" ]; then
		launchctl bootout "gui/$(id -u "$TARGET_USER")" "$AGENT" 2>/dev/null || true
		rm -f "$AGENT" 2>/dev/null || true
	fi
	rm -rf "$INSTALL_DIR" 2>/dev/null || true
	rm -f "$OLD_CLI" "$CLI" 2>/dev/null || true
	rm -rf "$SUPPORT" 2>/dev/null || true
}

uninstall() {
	if [ "${VPNFUSE_LOCK_HELD:-0}" != "1" ]; then
		launchctl bootout system "$PLIST" 2>/dev/null || true
		mkdir -p "$SUPPORT" 2>/dev/null || true
		python3 "$HERE/lib/statecli.py" --state "$SUPPORT/state.json" lock-exec --timeout 60 /bin/sh "$HERE/install.sh" --uninstall-internal
		return $?
	fi
	launchctl bootout system "$PLIST" 2>/dev/null || true
	AGENT="/Users/$TARGET_USER/Library/LaunchAgents/com.vpnfuse.menu.plist"
	if [ -f "$AGENT" ]; then
		launchctl bootout "gui/$(id -u "$TARGET_USER")" "$AGENT" 2>/dev/null || true
		rm -f "$AGENT"
	fi
	# The menu may have been opened by hand, so launchd does not own it.
	killall VPNFuse 2>/dev/null || true
	rm -rf "$APP" "$LEGACY_DIR" "/Applications/VPN Fuse Unload.app" "/Applications/Выгрузить VPN Fuse.app" "/Applications/Остановить VPN Fuse.app"
	rm -f "$SUDOERS"
	rm -f "$NEWSYSLOG"
	rm -f "$PLIST" "$PREFIX/com.vpnfuse.apply" "$OLD_CLI" "$CLI"
	rm -rf "$INSTALL_DIR"
	if [ -s "$SUPPORT/pf.token" ]; then
		pfctl -X "$(tr -d '[:space:]' <"$SUPPORT/pf.token")" >/dev/null 2>&1 || true
	fi
	pfctl -a "$ANCHOR" -F rules 2>/dev/null || true
	pfctl -f /etc/pf.conf 2>/dev/null || true
	rm -rf "$SUPPORT"
	echo "removed. system ruleset reloaded from /etc/pf.conf"
}

case "${1:-}" in
--rollback-internal)
	shift
	VPNFUSE_LOCK_HELD=1
	rollback "$@"
	exit $?
	;;
--uninstall-internal)
	VPNFUSE_LOCK_HELD=1
	uninstall
	exit $?
	;;
esac

if [ "${1:-}" = "--uninstall" ]; then
	uninstall
	exit $?
fi

install_files() {
mkdir -p "$SUPPORT" "$INSTALL_DIR"
chown root:wheel "$SUPPORT" "$INSTALL_DIR"
chmod 755 "$SUPPORT" "$INSTALL_DIR"
: >"$SUPPORT/apply.lockfile"
chown root:wheel "$SUPPORT/apply.lockfile"
chmod 0600 "$SUPPORT/apply.lockfile"
: >"$SUPPORT/pf.anchor"
chown root:wheel "$SUPPORT/pf.anchor"
chmod 0644 "$SUPPORT/pf.anchor"

install -m 0755 -o root -g wheel "$HERE/bin/ks-apply" "$PREFIX/com.vpnfuse.apply"
install -m 0644 -o root -g wheel "$HERE/lib/policy.py" "$INSTALL_DIR/policy.py"
install -m 0644 -o root -g wheel "$HERE/lib/statecli.py" "$INSTALL_DIR/statecli.py"

if [ ! -f "$SUPPORT/state.json" ]; then
	# Atomic: an interrupted write must not leave a half-valid state behind.
	seed=$(mktemp "$SUPPORT/state.XXXXXX")
	printf '%s\n' '{"version": 1, "mode": "always", "armed": false, "paused_until": 0, "endpoints": [], "lan_cidrs": [], "auto_endpoint": true}' >"$seed"
	chown root:wheel "$seed"
	chmod 0644 "$seed"
	mv "$seed" "$SUPPORT/state.json"
fi

sed "s#__ANCHOR__#$ANCHOR#" >"$PLIST" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>__ANCHOR__.apply</string>
	<key>ProgramArguments</key>
	<array><string>/Library/PrivilegedHelperTools/__ANCHOR__.apply</string></array>
	<key>RunAtLoad</key><true/>
	<key>StartInterval</key><integer>30</integer>
	<key>StandardErrorPath</key><string>/var/log/__ANCHOR__.log</string>
</dict>
</plist>
PLIST
chown root:wheel "$PLIST"
chmod 0644 "$PLIST"

cat >"$NEWSYSLOG" <<'NEWSYSLOG'
/var/log/com.vpnfuse.log root:wheel 640 3 512 * J
NEWSYSLOG
chown root:wheel "$NEWSYSLOG"
chmod 0644 "$NEWSYSLOG"

mkdir -p /usr/local/bin
rm -f "$OLD_CLI"
install -m 0755 "$HERE/bin/vpnfuse" "$CLI"

# --- menu bar app -----------------------------------------------------------
BUILD_DIR=$(mktemp -d /tmp/vpnfuse.app.XXXXXX)
BUILD="$BUILD_DIR/VPN Fuse.app"
MENU_INSTALLED=no
if command -v swiftc >/dev/null 2>&1; then
	mkdir -p "$BUILD/Contents/MacOS" "$BUILD/Contents/Resources"
	if swiftc -O "$HERE/Sources/MenuApp/main.swift" -o "$BUILD/Contents/MacOS/VPNFuse" 2>/dev/null; then
		RESOURCES="$HERE/Sources/MenuApp/Resources"
		cp "$RESOURCES/AppIcon.icns" "$RESOURCES/ShieldActive.png" "$RESOURCES/ShieldActive@2x.png" \
			"$RESOURCES/ShieldInactive.png" "$RESOURCES/ShieldInactive@2x.png" \
			"$RESOURCES/ShieldError.png" "$RESOURCES/ShieldError@2x.png" "$BUILD/Contents/Resources/"
		cat >"$BUILD/Contents/Info.plist" <<'INFO'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key><string>VPN Fuse</string>
	<key>CFBundleIdentifier</key><string>com.vpnfuse.menu</string>
	<key>CFBundleExecutable</key><string>VPNFuse</string>
	<key>CFBundlePackageType</key><string>APPL</string>
	<key>CFBundleShortVersionString</key><string>0.1.1</string>
	<key>CFBundleIconFile</key><string>AppIcon</string>
	<key>CFBundleLocalizations</key><array><string>en</string><string>ru</string></array>
	<key>LSMultipleInstancesProhibited</key><true/>
	<key>LSUIElement</key><true/>
	<key>LSMinimumSystemVersion</key><string>14.0</string>
</dict>
</plist>
INFO
		# mktemp creates the bundle 0700; a user-space menu app must be readable.
		chmod 755 "$BUILD" "$BUILD/Contents" "$BUILD/Contents/MacOS"
		chmod 755 "$BUILD/Contents/MacOS/VPNFuse"
		chmod 644 "$BUILD/Contents/Info.plist"
		chown -R root:wheel "$BUILD"
		xattr -cr "$BUILD" 2>/dev/null || true
		if codesign -f -s - "$BUILD" && codesign --verify --strict "$BUILD"; then
			rm -rf "$APP" "$LEGACY_DIR" "/Applications/VPN Fuse Unload.app" \
				"/Applications/Выгрузить VPN Fuse.app" "/Applications/Остановить VPN Fuse.app"
			mv "$BUILD" "$APP"
			MENU_INSTALLED=yes
		fi
	fi
fi
rm -rf "$BUILD_DIR"

# Only these exact argument sets run without a password: the menu cannot ask
# the helper to do anything else.
if [ "$MENU_INSTALLED" = "yes" ] && [ -n "$TARGET_USER" ] && id "$TARGET_USER" >/dev/null 2>&1; then
	SUDO_TMP=$(mktemp /tmp/vpnfuse.sudoers.XXXXXX)
	{
		printf '%s ALL=(root) NOPASSWD: %s --state-cmd on --flush-states\n' "$TARGET_USER" "$PREFIX/com.vpnfuse.apply"
		printf '%s ALL=(root) NOPASSWD: %s --state-cmd off\n' "$TARGET_USER" "$PREFIX/com.vpnfuse.apply"
		printf '%s ALL=(root) NOPASSWD: %s --state-cmd endpoint *\n' "$TARGET_USER" "$PREFIX/com.vpnfuse.apply"
	} >"$SUDO_TMP"
	if visudo -cf "$SUDO_TMP" >/dev/null 2>&1; then
		install -m 0440 -o root -g wheel "$SUDO_TMP" "$SUDOERS"
	else
		echo "warning: sudoers rule rejected, menu actions will ask for a password" >&2
	fi
	rm -f "$SUDO_TMP"

	USER_HOME=$(eval echo "~$TARGET_USER")
	AGENT="$USER_HOME/Library/LaunchAgents/com.vpnfuse.menu.plist"
	mkdir -p "$(dirname "$AGENT")"
	AGENT_EXISTS=false
	RUNATLOAD=true
	if [ -f "$AGENT" ]; then
		AGENT_EXISTS=true
		OLD_RUNATLOAD=$(/usr/libexec/PlistBuddy -c "Print :RunAtLoad" "$AGENT" 2>/dev/null || true)
		if [ "$OLD_RUNATLOAD" = "false" ]; then RUNATLOAD=false; fi
	fi
	INSTALL_ID="$(date +%s)-$$"
	if [ "$AGENT_EXISTS" = "true" ]; then
		printf '{"upgrade": true, "install_id": "%s"}\n' "$INSTALL_ID" >"$SUPPORT/install-provenance.json"
	else
		printf '{"upgrade": false, "install_id": "%s"}\n' "$INSTALL_ID" >"$SUPPORT/install-provenance.json"
	fi
	chown root:wheel "$SUPPORT/install-provenance.json"
	chmod 0644 "$SUPPORT/install-provenance.json"
	sed "s#__RUNATLOAD__#$RUNATLOAD#" >"$AGENT" <<AGENTPLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>com.vpnfuse.menu</string>
	<key>ProgramArguments</key>
	<array><string>$APP/Contents/MacOS/VPNFuse</string><string>--login</string></array>
	<key>RunAtLoad</key><__RUNATLOAD__/>
	<key>ProcessType</key><string>Interactive</string>
</dict>
</plist>
AGENTPLIST
	chown "$TARGET_USER" "$AGENT"
	chmod 0644 "$AGENT"

fi

}

case "${1:-}" in
--install-files)
	VPNFUSE_LOCK_HELD=1
	install_files
	exit 0
	;;
esac

# Stop an existing daemon before mutating installed files. The lock is held
# only for the payload and released before the synchronous helper call.
launchctl bootout system "$PLIST" 2>/dev/null || true
if [ -n "$TARGET_USER" ] && id "$TARGET_USER" >/dev/null 2>&1; then
	USER_AGENT="$(eval echo "~$TARGET_USER")/Library/LaunchAgents/com.vpnfuse.menu.plist"
	launchctl bootout "gui/$(id -u "$TARGET_USER")" "$USER_AGENT" 2>/dev/null || true
fi
mkdir -p "$SUPPORT" "$INSTALL_DIR"
chown root:wheel "$SUPPORT" "$INSTALL_DIR"
chmod 755 "$SUPPORT" "$INSTALL_DIR"
: >"$SUPPORT/apply.lockfile"
chown root:wheel "$SUPPORT/apply.lockfile"
chmod 0600 "$SUPPORT/apply.lockfile"
if ! python3 "$HERE/lib/statecli.py" --state "$SUPPORT/state.json" lock-exec --timeout 60 /bin/sh "$HERE/install.sh" --install-files; then
	echo "error: could not install files (another apply is busy or installation failed)" >&2
	exit 1
fi

killall VPNFuse 2>/dev/null || true
launchctl bootstrap system "$PLIST"
trap 'rollback "interrupted during verification"' INT TERM HUP

# Apply synchronously: relying on the daemon's first run made the self-check
# race it, and a failed check rolled a healthy install back. A busy lock is
# retried once and never treated as a failed installation.
HELPER_RC=0
"$PREFIX/com.vpnfuse.apply" || HELPER_RC=$?
if [ "$HELPER_RC" -eq 75 ]; then
	sleep 2
	HELPER_RC=0
	"$PREFIX/com.vpnfuse.apply" || HELPER_RC=$?
fi
APPLY_DEFERRED=no
if [ "$HELPER_RC" -eq 75 ]; then
	APPLY_DEFERRED=yes
	echo "note: apply is still busy; the daemon will retry on its next run." >&2
elif [ "$HELPER_RC" -ne 0 ]; then
	rollback "applier failed right after install (rc $HELPER_RC)"
	exit 1
fi
if [ "$APPLY_DEFERRED" = "yes" ]; then
	trap - INT TERM HUP
	exit 0
fi

if [ -d "$APP" ]; then
	MENU_INSTALLED=yes
else
	MENU_INSTALLED=no
fi

# --- self-check: never leave the machine behind a policy we did not verify ---
sleep 3
if ! pfctl -sr 2>/dev/null | grep -q "anchor \"$ANCHOR\""; then
	rollback "anchor is not attached after install"
	exit 1
fi
STATUS_RC=0
STATUS_OUT=$(python3 "$INSTALL_DIR/statecli.py" --state "$SUPPORT/state.json" status 2>&1) || STATUS_RC=$?
if [ "$STATUS_RC" -eq 2 ]; then
	echo "warning: state is unreadable; preserved $SUPPORT; run sudo vpnfuse reset to recover" >&2
	trap - INT TERM HUP
	exit 0
fi
if [ "$STATUS_RC" -ne 0 ]; then
	rollback "state helper does not run after install"
	exit 1
fi
ARMED=$(python3 - "$SUPPORT/state.json" <<'PY'
import json,sys
try:
	data = json.load(open(sys.argv[1]))
except Exception:
	print("unknown"); raise SystemExit
print("yes" if data.get("armed") and data.get("endpoints") else "no")
PY
)
BLOCKING=$(pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -c 'block drop' || true)
if [ "$ARMED" != "yes" ] && [ "$BLOCKING" -gt 0 ]; then
	rollback "unarmed state produced blocking rules"
	exit 1
fi

DEFAULT_IF=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
IFACE=""
case "$DEFAULT_IF" in
utun*|"")
	for candidate in $(ifconfig -l | tr ' ' '\n' | grep -E '^(en|eth)[0-9]+$'); do
		if ifconfig "$candidate" 2>/dev/null | grep -q 'inet '; then IFACE=$candidate; break; fi
	done
	;;
*) IFACE=$DEFAULT_IF ;;
esac
if [ "$ARMED" = "yes" ]; then
	if ! ifconfig "$IFACE" 2>/dev/null | grep -q 'inet '; then
		rollback "armed install left $IFACE without an address"
		exit 1
	fi
	if tunnel_route; then
		if ! curl -fsS -4 -m 12 -o /dev/null https://example.com 2>/dev/null; then
			rollback "armed install left the machine without connectivity"
			exit 1
		fi
	else
		echo "note: VPN is not connected, so an armed switch leaves no internet until it connects." >&2
	fi
elif ! curl -fsS -4 -m 12 -o /dev/null https://example.com 2>/dev/null; then
	ADDRESS_OK=no
	if [ -n "$IFACE" ] && ifconfig "$IFACE" 2>/dev/null | grep -q 'inet '; then
		ADDRESS_OK=yes
	fi
	if [ "$ADDRESS_OK" = "yes" ]; then
		echo "note: this first rule load drops the active VPN tunnel." >&2
		echo "reconnect the VPN in its app; direct internet is not blocked (state: $(python3 "$INSTALL_DIR/statecli.py" --state "$SUPPORT/state.json" status | head -1))." >&2
	else
		echo "warning: $IFACE has no address after install; state is $(python3 "$INSTALL_DIR/statecli.py" --state "$SUPPORT/state.json" status | head -1)" >&2
	fi
fi

trap - INT TERM HUP

echo "installed."
echo "state: $(python3 "$INSTALL_DIR/statecli.py" --state "$SUPPORT/state.json" status | tr '\n' ' ')"
echo "next: sudo vpnfuse endpoint <server-ip:port>, then sudo vpnfuse on"
if [ "$MENU_INSTALLED" = "yes" ]; then
	echo "menu: значок в строке меню (VPN Fuse)"
else
	echo "menu: не собран (нет swiftc); управление через vpnfuse"
fi
