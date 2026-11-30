#!/usr/bin/env bash
# Install the user units that keep every vault in sync: a path unit that reacts to a saved
# vault, a timer that catches up (for example after the daemon is unlocked), and the service
# both of them start. Needs no root. Re-run after adding or moving a vault.
#
# Usage: install_vault_sync.sh [--dry-run | --uninstall]
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-/usr/bin/python3}"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
NAME="auto-pass-vault-sync"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(/usr/bin/id -u)}"

mode="${1:-install}"
case "$mode" in
install | --dry-run | --uninstall) ;;
*)
	echo "usage: $0 [--dry-run | --uninstall]" >&2
	exit 2
	;;
esac

if [[ $mode == --uninstall ]]; then
	systemctl --user disable --now "$NAME.path" "$NAME.timer" || true
	rm -f "$UNIT_DIR/$NAME".{service,path,timer}
	systemctl --user daemon-reload
	echo "removed $NAME units"
	exit 0
fi

command -v keepassxc-cli >/dev/null || {
	echo "keepassxc-cli is not installed" >&2
	exit 1
}
vaults="$(cd "$REPO" && PYTHONPATH="$REPO/src" "$PYTHON" -c \
	'from auto_pass.consolidate import vault_paths; print(*vault_paths("").values(), sep="\n")')"
[[ -n $vaults ]] || {
	echo "no vault files found; check config/keepass-dbs.local.json" >&2
	exit 1
}

service="[Unit]
Description=auto-pass two-way vault sync
StartLimitIntervalSec=0

[Service]
Type=oneshot
WorkingDirectory=$REPO
Environment=PYTHONPATH=$REPO/src
ExecStart=$PYTHON -m auto_pass consolidate --auto
TimeoutStartSec=600"

path_unit="[Unit]
Description=Sync the KeePass vaults when one is saved

[Path]
$(while IFS= read -r vault; do echo "PathChanged=$vault"; done <<<"$vaults")

[Install]
WantedBy=default.target"

timer="[Unit]
Description=Catch up on KeePass vault sync

[Timer]
OnActiveSec=30s
OnUnitInactiveSec=2min

[Install]
WantedBy=timers.target"

if [[ $mode == --dry-run ]]; then
	printf '# %s\n%s\n\n' "$NAME.service" "$service" "$NAME.path" "$path_unit" "$NAME.timer" "$timer"
	exit 0
fi

mkdir -p "$UNIT_DIR"
printf '%s\n' "$service" >"$UNIT_DIR/$NAME.service"
printf '%s\n' "$path_unit" >"$UNIT_DIR/$NAME.path"
printf '%s\n' "$timer" >"$UNIT_DIR/$NAME.timer"
systemctl --user daemon-reload
systemctl --user enable "$NAME.path" "$NAME.timer"
systemctl --user restart "$NAME.path" "$NAME.timer"
systemctl --user is-active --quiet "$NAME.path" "$NAME.timer"
systemctl --user start "$NAME.service"
echo "installed and ran $NAME; logs: journalctl --user -u $NAME.service"
