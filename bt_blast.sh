#!/data/data/com.termux/files/usr/bin/bash

# Arguments:
#   No args / "true" / "search" / "scan" / "loop" -> nonstop BT auto-enable, discover, connect, max vol on BT, pause+vol 0 on disconnect
#   "false" / "0" / "off" / "stop" / "disconnect"  -> stop running daemon, pause media, set volume 0, kill all rish, and exit
#   $2 = DEVICE_NAME (optional, e.g. from Tasker)
#   $3 = FOREGROUND_APP (optional, e.g. "%APP" or "%WIN" from Tasker)
RAW_MODE="${1:-loop}"
DEVICE_NAME="${2:-Unknown}"
FG_APP="${3:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_FILE="$HOME/.bt_state.flag"
PID_FILE="$HOME/.bt_blast.pid"
BT_HELPER_REMOTE="/data/local/tmp/bt_helper.jar"
SCAN_TIMEOUT_MS="${SCAN_TIMEOUT_MS:-4000}"
BLACKLIST_TTL="${BLACKLIST_TTL:-30}"

# Resolve helper JAR: explicit env override -> ~/.bt_helper.jar -> repo dist/bt_helper.jar
if [ -n "${BT_HELPER_LOCAL:-}" ]; then
    :
elif [ -f "$HOME/.bt_helper.jar" ]; then
    BT_HELPER_LOCAL="$HOME/.bt_helper.jar"
elif [ -f "$SCRIPT_DIR/dist/bt_helper.jar" ]; then
    BT_HELPER_LOCAL="$SCRIPT_DIR/dist/bt_helper.jar"
else
    BT_HELPER_LOCAL="$HOME/.bt_helper.jar"
fi

MODE="run"
case "${RAW_MODE,,}" in
    false|0|off|no|stop|disconnect|disconnected) MODE="stop" ;;
esac

STOP_REQUESTED=0
DAEMON_PID=""
IN_PIPE_OPEN=0

kill_all_rish() {
    # Terminate local daemon wrapper and its children first
    if [ -n "$DAEMON_PID" ]; then
        pkill -TERM -P "$DAEMON_PID" 2>/dev/null || true
        kill -TERM "$DAEMON_PID" 2>/dev/null || true
    fi
    # Close stdin pipe so BtHelper's stdin-guard triggers clean shutdown (disconnect UiAutomation + cancelDiscovery)
    if [ "$IN_PIPE_OPEN" -eq 1 ]; then
        exec 3>&- 2>/dev/null || true
        IN_PIPE_OPEN=0
    fi
    # Kill all rish / ShizukuShellLoader / bt_helper processes (anchored to real app_process binaries)
    pkill -TERM -f "^/system/bin/app_process.*ShizukuShellLoader" 2>/dev/null || true
    pkill -TERM -f "^/system/bin/app_process.*BtHelper" 2>/dev/null || true
    pkill -TERM -x "rish" 2>/dev/null || true
    pkill -TERM -x "bt_helper" 2>/dev/null || true
    sleep 0.15
    # Force-kill any stubborn survivors
    if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
        pkill -KILL -P "$DAEMON_PID" 2>/dev/null || true
        kill -KILL "$DAEMON_PID" 2>/dev/null || true
    fi
    pkill -KILL -f "^/system/bin/app_process.*ShizukuShellLoader" 2>/dev/null || true
    pkill -KILL -f "^/system/bin/app_process.*BtHelper" 2>/dev/null || true
    pkill -KILL -x "rish" 2>/dev/null || true
    pkill -KILL -x "bt_helper" 2>/dev/null || true
    DAEMON_PID=""
}

stop_previous_watchdog() {
    local OLD_PID
    if [ -f "$PID_FILE" ]; then
        OLD_PID=$(tr -dc '0-9' < "$PID_FILE" 2>/dev/null)
        if [ -n "$OLD_PID" ] && [ "$OLD_PID" != "$$" ] && kill -0 "$OLD_PID" 2>/dev/null; then
            pkill -TERM -P "$OLD_PID" 2>/dev/null || true
            kill -TERM "$OLD_PID" 2>/dev/null || true
            sleep 0.2
            kill -0 "$OLD_PID" 2>/dev/null && kill -KILL "$OLD_PID" 2>/dev/null || true
        fi
        rm -f "$PID_FILE"
    fi
    kill_all_rish
}

ensure_bt_helper() {
    [ -f "$BT_HELPER_LOCAL" ] || { echo "ERROR: Missing $BT_HELPER_LOCAL (run ./build.sh first)"; return 1; }
    local LOCAL_SIZE REMOTE_RAW REMOTE_SIZE
    LOCAL_SIZE=$(wc -c < "$BT_HELPER_LOCAL" 2>/dev/null | tr -dc '0-9')
    REMOTE_RAW=$(rish -c "stat -c %s '$BT_HELPER_REMOTE' 2>/dev/null || echo 0" 2>/dev/null) || return 1
    REMOTE_SIZE=$(printf '%s\n' "$REMOTE_RAW" | awk '/^[0-9]+$/{print; exit}')
    if [ -z "$REMOTE_SIZE" ] || [ "$LOCAL_SIZE" != "$REMOTE_SIZE" ]; then
        rish -c "cat > '$BT_HELPER_REMOTE' && chmod 666 '$BT_HELPER_REMOTE'" < "$BT_HELPER_LOCAL" >/dev/null || return 1
    fi
    return 0
}

on_stop() {
    if [ "$STOP_REQUESTED" -eq 1 ]; then
        exit 130
    fi
    STOP_REQUESTED=1
    trap '' INT TERM HUP EXIT
    kill_all_rish
    rm -f "$PID_FILE" "$STATE_FILE"
    exit 0
}

# Stop any prior instance and stale rish processes first
stop_previous_watchdog

command -v rish >/dev/null 2>&1 || { echo "ERROR: rish not found (set up Shizuku rish in Termux)"; exit 1; }

# Explicit stop/disconnect mode
if [ "$MODE" = "stop" ]; then
    rm -f "$STATE_FILE" "$PID_FILE"
    if ensure_bt_helper; then
        rish -c "CLASSPATH='$BT_HELPER_REMOTE' exec /system/bin/app_process /data/local/tmp --nice-name=bt_helper BtHelper stop" 2>/dev/null || true
    fi
    kill_all_rish
    echo "STOPPED: Paused media and set volume to 0"
    exit 0
fi

trap 'on_stop' INT TERM HUP EXIT
echo "$$" > "$PID_FILE"

# Keep daemon alive inside ONE single rish session with all hot loops running natively in BtHelper.jar
while [ "$STOP_REQUESTED" -eq 0 ]; do
    if ! ensure_bt_helper; then
        echo "WAITING: Shizuku rish session unavailable, retrying..."
        sleep 2
        continue
    fi

    # Open a private FIFO pipe for daemon stdin so closing FD 3 on Ctrl+C signals immediate clean EOF shutdown
    FIFO=$(mktemp -u "${TMPDIR:-/data/data/com.termux/files/usr/tmp}/bt_blast_in.XXXXXX")
    mkfifo "$FIFO"
    exec 3<>"$FIFO"
    rm -f "$FIFO"
    IN_PIPE_OPEN=1

    # Escape arguments safely for remote shell
    Q_DEV=$(printf '%q' "$DEVICE_NAME")
    Q_FG=$(printf '%q' "$FG_APP")
    rish -c "CLASSPATH='$BT_HELPER_REMOTE' exec /system/bin/app_process /data/local/tmp --nice-name=bt_helper BtHelper daemon '$SCAN_TIMEOUT_MS' '$BLACKLIST_TTL' $Q_DEV $Q_FG --watch-stdin" <&3 &
    DAEMON_PID=$!

    while [ "$STOP_REQUESTED" -eq 0 ] && kill -0 "$DAEMON_PID" 2>/dev/null; do
        wait "$DAEMON_PID" 2>/dev/null || break
    done

    if [ "$IN_PIPE_OPEN" -eq 1 ]; then
        exec 3>&- 2>/dev/null || true
        IN_PIPE_OPEN=0
    fi
    DAEMON_PID=""

    if [ "$STOP_REQUESTED" -eq 0 ]; then
        echo "WAITING: BtHelper daemon exited, restarting..."
        sleep 1
    fi
done

kill_all_rish
rm -f "$PID_FILE" "$STATE_FILE"
exit 0
