#!/data/data/com.termux/files/usr/bin/bash

# Arguments:
#   No args / "true" / "search" / "scan" / "loop" -> nonstop BT auto-enable, discover, connect, max vol on BT, pause+vol 0 on disconnect
#   "false" / "0" / "off" / "stop" / "disconnect"  -> stop running daemon, pause media, set volume 0, and exit
#   $2 = DEVICE_NAME (optional, e.g. from Tasker)
#   $3 = FOREGROUND_APP (optional, e.g. "%APP" or "%WIN" from Tasker)
RAW_MODE="${1:-loop}"
DEVICE_NAME="${2:-Unknown}"
FG_APP="${3:-}"

STATE_FILE="$HOME/.bt_state.flag"
PID_FILE="$HOME/.bt_blast.pid"
BT_HELPER_LOCAL="$HOME/.bt_helper.jar"
BT_HELPER_REMOTE="/data/local/tmp/bt_helper.jar"
SCAN_TIMEOUT_MS="${SCAN_TIMEOUT_MS:-6000}"

MODE="run"
case "${RAW_MODE,,}" in
    false|0|off|no|stop|disconnect|disconnected) MODE="stop" ;;
esac

IN_BT=0
DID_INIT_DISC=0
STOP_REQUESTED=0
CR=$'\r'

# Persistent single rish (Shizuku) shell state
RISH_ACTIVE=0
RISH_IN_FD=""
RISH_OUT_FD=""

# In-RAM temporary blacklist (key -> expiry epoch seconds; never persisted to disk)
BLACKLIST_TTL="${BLACKLIST_TTL:-60}"
declare -A BL_UNTIL

prune_blacklist() {
    local now k
    now=$(date +%s)
    for k in "${!BL_UNTIL[@]}"; do
        if [ "$now" -ge "${BL_UNTIL[$k]}" ]; then
            unset "BL_UNTIL[$k]"
            echo "BLACKLIST EXPIRED: '$k' allowed again"
        fi
    done
}

blacklist_device() {
    local mac="$1" name="$2" now exp
    now=$(date +%s)
    exp=$((now + BLACKLIST_TTL))
    if [ -n "$mac" ]; then
        BL_UNTIL["${mac,,}"]="$exp"
    fi
    if [ -n "$name" ] && [ "$name" != "Unknown" ] && [ "$name" != "null" ]; then
        BL_UNTIL["${name,,}"]="$exp"
    fi
}

get_blacklist_b64() {
    prune_blacklist >/dev/null
    local k out=""
    for k in "${!BL_UNTIL[@]}"; do
        out+="${k}"$'\n'
    done
    [ -z "$out" ] && return 0
    printf '%s' "$out" | base64 | tr -d '\n'
}

# Parsed telemetry globals (populated by poll_state in a single round-trip)
P_BT_EN="" P_BT_ST="" P_BT_CN="" P_A2DP_MAC="" P_HID_MACS="" P_PERIPH_COD=""
P_MUS_DEV="" P_BT_NAME="" P_VOL_CUR="" P_VOL_MAX=""
P_MBS="" P_YT_PKG="" P_YT_ACT="" P_YT_PST="" P_YT_MTD="" P_FG_YT="" P_BT_DLG=""

stop_previous_watchdog() {
    local OLD_PID
    if [ -f "$PID_FILE" ]; then
        OLD_PID=$(tr -dc '0-9' < "$PID_FILE" 2>/dev/null)
        if [ -n "$OLD_PID" ] && [ "$OLD_PID" != "$$" ] && kill -0 "$OLD_PID" 2>/dev/null; then
            kill -TERM "$OLD_PID" 2>/dev/null || true
            sleep 0.3
        fi
        rm -f "$PID_FILE"
    fi
}

close_rish_session() {
    if [ "$RISH_ACTIVE" -eq 1 ]; then
        printf 'exit\n' >&"$RISH_IN_FD" 2>/dev/null || true
        eval "exec ${RISH_IN_FD}>&- ${RISH_OUT_FD}<&-" 2>/dev/null || true
        [ -n "${RISH_SH_PID:-}" ] && kill -TERM "$RISH_SH_PID" 2>/dev/null || true
        [ -n "${RISH_SH_PID:-}" ] && wait "$RISH_SH_PID" 2>/dev/null || true
    fi
    RISH_ACTIVE=0
    RISH_IN_FD=""
    RISH_OUT_FD=""
}

# Start or reuse ONE persistent rish shell session for all commands
ensure_rish_session() {
    if [ "$RISH_ACTIVE" -eq 1 ] && [ -n "${RISH_SH_PID:-}" ] && kill -0 "$RISH_SH_PID" 2>/dev/null; then
        return 0
    fi
    close_rish_session
    command -v rish >/dev/null 2>&1 || return 1
    command -v script >/dev/null 2>&1 || return 1

    coproc RISH_SH { script -q -c "rish" /dev/null 2>/dev/null; }
    RISH_IN_FD="${RISH_SH[1]}"
    RISH_OUT_FD="${RISH_SH[0]}"

    printf 'stty -echo 2>/dev/null; export PS1="" PS2=""\necho __READY_""$(id -u)__\n' >&"$RISH_IN_FD"
    local line ready=0
    while IFS= read -r -t 6 line <&"$RISH_OUT_FD"; do
        line="${line%$CR}"
        if [[ "$line" == __READY_2000__ ]] || [[ "$line" == __READY_0__ ]]; then
            ready=1
            break
        fi
    done
    [ "$ready" -eq 1 ] || { close_rish_session; return 1; }
    RISH_ACTIVE=1

    # Define compact helper functions inside the single persistent rish shell
    run_rish '
_bt_poll() {
  dumpsys bluetooth_manager 2>/dev/null | awk "
    /^Bluetooth Status/{s=1;next} s && /^[^ ]/{s=0} s && /^[ ]*enabled:/{print \"@BT_EN=\"\$2}
    /^AdapterProperties/{a=1;next} a && /^[^ ]/{a=0} a && /^[ ]*State:/{print \"@BT_ST=\"\$2} a && /ConnectionState:/{print \"@BT_CN=\"\$2}
    /^A2DP Peers State:/{p=1;next} p && /^[^ ]/{p=0} p && /Source: active peer:/{sub(/.*Source: active peer:[ ]*/,\"\"); print \"@A2DP_MAC=\"\$0}
    /^Profile: HidHostService/{h=1;next} h && /^Profile:/{h=0} h && /^[ ]*mInputDevices:/{m=1;next} m && /^[ ]*$/{m=0} m{print \"@HID_LINE=\"\$0}
    /0x[0-9a-fA-F]*05[0-9a-fA-F]{2}/{periph=1}
    END{if(periph) print \"@PERIPH_COD=1\"}
  "
  dumpsys audio 2>/dev/null | awk "
    /^- STREAM_MUSIC:/{m=1;next} m && /^- /{m=0} m && /^[ ]*Devices:/{sub(/^[ ]*Devices:[ ]*/,\"\"); print \"@MUS_DEV=\"\$0}
    /^Audio routes:/{r=1;next} r && /^[^ ]/{r=0} r && /mBluetoothName=/{sub(/.*mBluetoothName=/,\"\"); print \"@BT_NAME=\"\$0}
  "
  cmd media_session volume --stream 3 --get 2>/dev/null | awk "/volume is /{print \"@VOL=\"\$0}"
  dumpsys media_session 2>/dev/null | awk "
    /Media button session is /{print \"@MBS=\"\$0}
    /Sessions Stack/{st=1;next}
    st && /package=/{pkg=\$0}
    st && /active=/{act=\$0}
    st && /state=PlaybackState/{pst=\$0}
    st && /metadata:/{
      if(first_pst==\"\"){first_pkg=pkg; first_act=act; first_pst=pst; first_mtd=\$0}
      if(pkg ~ /youtube/){print \"@YT_PKG=\"pkg; print \"@YT_ACT=\"act; print \"@YT_PST=\"pst; print \"@YT_MTD=\"\$0; found=1; exit}
    }
    END{if(!found && first_pst!=\"\"){print \"@YT_PKG=\"first_pkg; print \"@YT_ACT=\"first_act; print \"@YT_PST=\"first_pst; print \"@YT_MTD=\"first_mtd}}
  "
  dumpsys activity activities 2>/dev/null | awk "/topResumedActivity|ResumedActivity|mResumedActivity/{if(tolower(\$0) ~ /youtube/){print \"@FG_YT=1\"; exit}}"
  dumpsys window displays 2>/dev/null | awk "/mCurrentFocus/{if(\$0 ~ /BluetoothPermission|BluetoothPairing/) print \"@BT_DLG=1\"; exit}"
}
_bt_tap_pair() {
  local f xml coords cx cy btn chk ok_dump=0
  f=$(dumpsys window displays 2>/dev/null | grep -E "mCurrentFocus|mFocusedApp")
  case "$f" in *NotificationShade*) return 1 ;; esac
  case "$f" in *BluetoothPairingDialog*|*PairingActivity*|*BluetoothPairing*|*BluetoothPermissionActivity*|*RequestPermissionActivity*) ;; *) return 1 ;; esac
  for _ in 1 2 3; do
    if uiautomator dump --compressed /data/local/tmp/bt_ui.xml >/dev/null 2>&1 || \
       uiautomator dump /data/local/tmp/bt_ui.xml >/dev/null 2>&1; then
      ok_dump=1
      break
    fi
    sleep 0.2
  done
  [ "$ok_dump" -eq 1 ] || return 1
  xml=$(cat /data/local/tmp/bt_ui.xml 2>/dev/null)
  rm -f /data/local/tmp/bt_ui.xml 2>/dev/null
  [ -z "$xml" ] && return 1

  # If this is a messages/contacts permission prompt (not the Pair dialog), always press "Don'\''t allow"
  if echo "$f" | grep -qiE "BluetoothPermissionActivity" || echo "$xml" | grep -qiE "Don.t allow|access your messages|access to messages"; then
    if ! echo "$xml" | grep -qE "text=\"(Pair|PAIR)\""; then
      coords=$(echo "$xml" | tr "<" "\n" | awk '\''
        /enabled="true"/ && /clickable="true"/ {
          if($0 ~ /text="(Don.t allow|DON.T ALLOW|Deny|DENY|No|NO)"/ || $0 ~ /resource-id="[^"]*button2"/){
            if(match($0, /bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"/)){
              b=substr($0, RSTART, RLENGTH); gsub(/[^0-9]+/, " ", b); split(b, m, " ")
              print int((m[1]+m[3])/2) " " int((m[2]+m[4])/2); exit
            }
          }
        }
      '\'')
      if [ -n "$coords" ]; then
        cx="${coords%% *}"; cy="${coords#* }"
        input tap "$cx" "$cy" >/dev/null 2>&1 && { echo "@PERM_DENY=$cx,$cy"; return 0; }
      fi
      return 1
    fi
  fi

  # If pairing dialog has a checked contacts/messages access checkbox, uncheck it first
  chk=$(echo "$xml" | tr "<" "\n" | awk '\''
    /CheckBox/ && /checked="true"/ && /enabled="true"/ {
      if(match($0, /bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"/)){
        b=substr($0, RSTART, RLENGTH); gsub(/[^0-9]+/, " ", b); split(b, m, " ")
        print int((m[1]+m[3])/2) " " int((m[2]+m[4])/2); exit
      }
    }
  '\'')
  if [ -n "$chk" ]; then
    input tap "${chk%% *}" "${chk#* }" >/dev/null 2>&1 || true
  fi

  btn="pair"
  if echo "$xml" | grep -qiE "EditText|pairing code|enter pin|passkey|0000 or 1234|type the.*pin"; then
    btn="cancel_pin"
  elif echo "$xml" | grep -qiE "keyboard|keybd|kbd|mouse|gamepad|controller|joystick|joy-con|joycon|dualshock|dualsense|xbox|stylus|printer|scanner|(^|[^a-zA-Z])hid([^a-zA-Z]|$)"; then
    btn="cancel"
  fi
  coords=$(echo "$xml" | tr "<" "\n" | awk -v btn="$btn" '\''
    /enabled="true"/ && /clickable="true"/ {
      ok=0
      if(btn=="cancel" || btn=="cancel_pin"){if($0 ~ /resource-id="[^"]*button2"/ || $0 ~ /text="(Cancel|CANCEL|Deny|DECLINE)"/) ok=1}
      else{if($0 ~ /resource-id="[^"]*button1"/ || $0 ~ /text="(Pair|PAIR|Allow|ALLOW|OK|Connect)"/) ok=1}
      if(ok && match($0, /bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"/)){
        b=substr($0, RSTART, RLENGTH)
        gsub(/[^0-9]+/, " ", b)
        split(b, m, " ")
        print int((m[1]+m[3])/2) " " int((m[2]+m[4])/2); exit
      }
    }
  '\'')
  if [ -n "$coords" ]; then
    cx="${coords%% *}"
    cy="${coords#* }"
    input tap "$cx" "$cy" >/dev/null 2>&1 && {
      if [ "$btn" = "cancel_pin" ]; then echo "@PAIRING_CODE_CANCEL=$cx,$cy"
      elif [ "$btn" = "cancel" ]; then echo "@PAIRING_CANCEL=$cx,$cy"
      else echo "@PAIRING_TAP=$cx,$cy"
      fi
      return 0
    }
  fi
  return 1
}
' >/dev/null 2>&1 || return 1

    return 0
}

# Execute a command inside the persistent rish session; output is stored in RISH_OUT_TEXT
run_rish() {
    local cmd="$1" timeout_s="${2:-10}"
    RISH_OUT_TEXT=""
    ensure_rish_session || return 1

    local sentinel="__DONE_${RANDOM}_${RANDOM}__"
    printf '%s\necho "%s"":""$?"\n' "$cmd" "$sentinel" >&"$RISH_IN_FD" 2>/dev/null || {
        close_rish_session
        return 1
    }

    local line rc=0 got_done=0
    while IFS= read -r -t "$timeout_s" line <&"$RISH_OUT_FD"; do
        line="${line%$CR}"
        case "$line" in
            "$sentinel":*)
                rc="${line##*:}"
                got_done=1
                break
                ;;
            *)
                RISH_OUT_TEXT+="${line}"$'\n'
                ;;
        esac
    done

    if [ "$got_done" -eq 0 ]; then
        close_rish_session
        return 1
    fi
    return "$rc"
}

# Deploy BtHelper DEX jar via the existing rish session if missing or size differs
ensure_bt_helper() {
    [ -f "$BT_HELPER_LOCAL" ] || return 1
    local LOCAL_SIZE REMOTE_SIZE B64
    LOCAL_SIZE=$(wc -c < "$BT_HELPER_LOCAL" 2>/dev/null | tr -dc '0-9')
    run_rish "stat -c %s '$BT_HELPER_REMOTE' 2>/dev/null || echo 0" 4 || return 1
    REMOTE_SIZE=$(echo "$RISH_OUT_TEXT" | awk '/^[0-9]+$/{print; exit}')
    if [ -z "$REMOTE_SIZE" ] || [ "$LOCAL_SIZE" != "$REMOTE_SIZE" ]; then
        B64=$(base64 < "$BT_HELPER_LOCAL" | tr -d '\n')
        run_rish "echo '$B64' | base64 -d > '$BT_HELPER_REMOTE' && chmod 666 '$BT_HELPER_REMOTE'" 10 || return 1
    fi
    return 0
}

# Poll BT, Audio, Volume, Media, and Foreground state in ONE single rish round-trip
poll_state() {
    P_BT_EN="" P_BT_ST="" P_BT_CN="" P_A2DP_MAC="" P_HID_MACS="" P_PERIPH_COD=""
    P_MUS_DEV="" P_BT_NAME="" P_VOL_CUR="" P_VOL_MAX=""
    P_MBS="" P_YT_PKG="" P_YT_ACT="" P_YT_PST="" P_YT_MTD="" P_FG_YT="" P_BT_DLG=""

    run_rish "_bt_poll" 8 || return 1

    local line macs=""
    while IFS= read -r line; do
        case "$line" in
            @BT_EN=*) P_BT_EN="${line#@BT_EN=}" ;;
            @BT_ST=*) P_BT_ST="${line#@BT_ST=}" ;;
            @BT_CN=*) P_BT_CN="${line#@BT_CN=}" ;;
            @A2DP_MAC=*) P_A2DP_MAC="${line#@A2DP_MAC=}" ;;
            @PERIPH_COD=*) P_PERIPH_COD="1" ;;
            @HID_LINE=*)
                while [[ "$line" =~ ([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2} ]]; do
                    macs+="${BASH_REMATCH[0]} "
                    line="${line#*"${BASH_REMATCH[0]}"}"
                done
                ;;
            @MUS_DEV=*) P_MUS_DEV="${line#@MUS_DEV=}" ;;
            @BT_NAME=*) P_BT_NAME="${line#@BT_NAME=}" ;;
            @VOL=*)
                if [[ "$line" =~ volume\ is\ ([0-9]+)\ in\ range\ \[0\.\.([0-9]+)\] ]]; then
                    P_VOL_CUR="${BASH_REMATCH[1]}"
                    P_VOL_MAX="${BASH_REMATCH[2]}"
                fi
                ;;
            @MBS=*) P_MBS="${line#@MBS=}" ;;
            @YT_PKG=*) P_YT_PKG="${line#@YT_PKG=}" ;;
            @YT_ACT=*) P_YT_ACT="${line#@YT_ACT=}" ;;
            @YT_PST=*) P_YT_PST="${line#@YT_PST=}" ;;
            @YT_MTD=*) P_YT_MTD="${line#@YT_MTD=}" ;;
            @FG_YT=*) P_FG_YT="1" ;;
            @BT_DLG=*) P_BT_DLG="1" ;;
        esac
    done <<< "$RISH_OUT_TEXT"
    P_HID_MACS="${macs% }"
    return 0
}

is_bt_audio_routed_from_poll() {
    [ "$P_BT_EN" = "true" ] && [ "$P_BT_ST" = "ON" ] && [ "$P_BT_CN" = "STATE_CONNECTED" ] || return 1

    if ! echo "$P_MUS_DEV" | grep -qiE "bt_a2dp|ble_headset|ble_speaker|ble_broadcast|hearing_aid" && \
       { [ -z "$P_BT_NAME" ] || [ "$P_BT_NAME" = "null" ]; }; then
        return 1
    fi

    if [ -n "$P_BT_NAME" ] && [ "$P_BT_NAME" != "null" ]; then
        DEVICE_NAME="$P_BT_NAME"
    elif [ -n "$P_A2DP_MAC" ] && [ "$P_A2DP_MAC" != "null" ] && [ "$P_A2DP_MAC" != "00:00:00:00:00:00" ]; then
        if [ -z "$DEVICE_NAME" ] || [ "$DEVICE_NAME" = "Unknown" ] || [ "$DEVICE_NAME" = "Bluetooth" ] || [[ "$DEVICE_NAME" == %* ]]; then
            DEVICE_NAME="$P_A2DP_MAC"
        fi
    fi
    return 0
}

set_max_volume() {
    ensure_bt_helper || return 1
    run_rish "CLASSPATH='$BT_HELPER_REMOTE' app_process /data/local/tmp BtHelper vol-max" 6 >/dev/null 2>&1
}

set_zero_volume() {
    ensure_bt_helper || return 1
    run_rish "CLASSPATH='$BT_HELPER_REMOTE' app_process /data/local/tmp BtHelper vol-zero" 6 >/dev/null 2>&1
}

send_media_key() {
    local ACTION="$1"
    run_rish "cmd media_session dispatch '$ACTION'" 4 >/dev/null 2>&1
}

guard_against_hid_from_poll() {
    if [ -n "$P_HID_MACS" ] || [ -n "$P_PERIPH_COD" ]; then
        ensure_bt_helper || return 0
        run_rish "CLASSPATH='$BT_HELPER_REMOTE' app_process /data/local/tmp BtHelper disconnect-hid $P_HID_MACS" 8 >/dev/null 2>&1 || true
        local line
        while IFS= read -r line; do
            case "$line" in
                KICKED_HID\|*) echo "SECURITY: Disconnected & removed HID/peripheral ${line#KICKED_HID|}" ;;
            esac
        done <<< "$RISH_OUT_TEXT"
    fi
}

ensure_bt_enabled() {
    [ "$P_BT_EN" = "true" ] && [ "$P_BT_ST" = "ON" ] && return 0
    echo "BLUETOOTH OFF ($P_BT_ST): Turning Bluetooth ON..."
    run_rish "cmd bluetooth_manager enable" 6 >/dev/null 2>&1 || true
    for _ in 1 2 3 4 5 6; do
        sleep 0.5
        poll_state || return 1
        [ "$P_BT_EN" = "true" ] && [ "$P_BT_ST" = "ON" ] && return 0
    done
    return 1
}

# Run discovery + pairing-dialog watcher inside the SAME single rish shell
connect_random_bt_audio() {
    ensure_bt_helper || return 1
    prune_blacklist
    local bl_b64 cmd_str
    bl_b64=$(get_blacklist_b64)
    cmd_str="
CLASSPATH='$BT_HELPER_REMOTE' app_process /data/local/tmp BtHelper scan-and-connect '$SCAN_TIMEOUT_MS' '$bl_b64' &
HPID=\$!
while kill -0 \"\$HPID\" 2>/dev/null; do
  _bt_tap_pair || true
  sleep 0.15
done
wait \"\$HPID\"
_bt_tap_pair || true
"
    run_rish "$cmd_str" 35 || true

    local line conn_name mac name reason
    while IFS= read -r line; do
        case "$line" in
            @PAIRING_TAP=*) echo "PAIRING: Auto-tapped Pair (${line#@PAIRING_TAP=})" ;;
            @PAIRING_CODE_CANCEL=*) echo "SECURITY: Cancelled pairing-code prompt (${line#@PAIRING_CODE_CANCEL=})" ;;
            @PAIRING_CANCEL=*) echo "SECURITY: Cancelled pairing prompt for blocked peripheral/HID (${line#@PAIRING_CANCEL=})" ;;
            @PERM_DENY=*) echo "SECURITY: Denied contacts/messages access (${line#@PERM_DENY=})" ;;
            UNPAIRED_OOR\|*)
                mac=$(echo "$line" | cut -d'|' -f2)
                name=$(echo "$line" | cut -d'|' -f3-)
                blacklist_device "$mac" "$name"
                echo "UNPAIRED (out of range, 60s RAM blacklist): $name ($mac)"
                ;;
            KICKED_HID\|*)
                mac=$(echo "$line" | cut -d'|' -f2)
                name=$(echo "$line" | cut -d'|' -f3)
                reason=$(echo "$line" | cut -d'|' -f4-)
                blacklist_device "$mac" "$name"
                echo "SECURITY: Disconnected & removed HID/peripheral $name ($mac) [$reason] (60s RAM blacklist)"
                ;;
            FAILED\|*)
                mac=$(echo "$line" | cut -d'|' -f2)
                name=$(echo "$line" | cut -d'|' -f3)
                reason=$(echo "$line" | cut -d'|' -f4-)
                blacklist_device "$mac" "$name"
                echo "FAILED ($reason, 60s RAM blacklist): $name ($mac)"
                ;;
            SKIP_BLACKLISTED\|*)
                mac=$(echo "$line" | cut -d'|' -f2)
                name=$(echo "$line" | cut -d'|' -f3-)
                echo "SKIPPED (60s RAM blacklist): $name ($mac)"
                ;;
            TRYING\|*) echo "CYCLING: Trying ${line#TRYING|}" ;;
            CONNECTED\|*)
                conn_name=$(echo "$line" | cut -d'|' -f3-)
                [ -n "$conn_name" ] && DEVICE_NAME="$conn_name"
                ;;
        esac
    done <<< "$RISH_OUT_TEXT"

    echo "$RISH_OUT_TEXT" | grep -qE "^(CONNECTED|ALREADY_CONNECTED)" || return 1

    for _ in 1 2 3 4 5; do
        poll_state || return 1
        is_bt_audio_routed_from_poll && return 0
        sleep 0.4
    done
    return 1
}

is_youtube_or_media_ready_from_poll() {
    if [ -n "$FG_APP" ] && [[ "$FG_APP" != %* ]]; then
        echo "$FG_APP" | grep -qiE "youtube|com\.google\.android\.youtube|app\.revanced\.android\.youtube" && return 0
    fi
    [ "$P_FG_YT" = "1" ] && return 0
    echo "$P_MBS" | grep -qi "youtube" && return 0
    if echo "$P_YT_PKG" | grep -qi "youtube"; then
        echo "$P_YT_ACT" | grep -q "active=true" && return 0
        echo "$P_YT_PST" | grep -qE "PAUSED\(2\)|BUFFERING\(6\)|PLAYING\(3\)" && return 0
        [ -n "$P_YT_MTD" ] && ! echo "$P_YT_MTD" | grep -q "size=0, description=null" && return 0
    fi
    return 1
}

is_media_paused_from_poll() {
    echo "$P_YT_PST" | grep -qE "state=(PAUSED\(2\)|BUFFERING\(6\)|STOPPED\(1\)|NONE\(0\)|2|6|1|0)(,|}|[[:space:]]|$)"
}

# Stop any prior instance first
stop_previous_watchdog

# Explicit stop/disconnect mode
if [ "$MODE" = "stop" ]; then
    rm -f "$STATE_FILE" "$PID_FILE"
    if ensure_rish_session; then
        send_media_key "pause"
        set_zero_volume
        close_rish_session
    fi
    echo "STOPPED: Paused media and set volume to 0"
    exit 0
fi

on_stop() {
    STOP_REQUESTED=1
    close_rish_session
    rm -f "$PID_FILE" "$STATE_FILE"
    exit 0
}
trap 'on_stop' TERM INT
echo "$$" > "$PID_FILE"

# Nonstop single-rish-session loop
while [ "$STOP_REQUESTED" -eq 0 ]; do
    if ! poll_state; then
        echo "WAITING: Shizuku rish session unavailable, retrying..."
        sleep 2
        continue
    fi

    guard_against_hid_from_poll

    if [ "$P_BT_DLG" = "1" ]; then
        run_rish "_bt_tap_pair" 6 >/dev/null 2>&1 || true
    fi

    if is_bt_audio_routed_from_poll; then
        if [ "$IN_BT" -eq 0 ]; then
            IN_BT=1
            DID_INIT_DISC=0
            echo "true" > "$STATE_FILE"
            set_max_volume

            if is_youtube_or_media_ready_from_poll || is_media_paused_from_poll; then
                send_media_key "play"
                echo "CONNECTED to $DEVICE_NAME -> Sent PLAY at 100% volume"
            else
                echo "CONNECTED to $DEVICE_NAME -> Volume 100% (no active media session)"
            fi
        else
            # Only invoke BtHelper vol-max when volume actually dropped below max
            if [ -n "$P_VOL_CUR" ] && [ -n "$P_VOL_MAX" ] && [ "$P_VOL_CUR" -lt "$P_VOL_MAX" ] 2>/dev/null; then
                set_max_volume
                echo "VOLUME RESTORED: $P_VOL_CUR -> $P_VOL_MAX (100% on $DEVICE_NAME)"
            fi

            if is_media_paused_from_poll; then
                if is_youtube_or_media_ready_from_poll || echo "$P_YT_PST" | grep -qE "state=(PAUSED\(2\)|BUFFERING\(6\)|2|6)(,|}|[[:space:]]|$)"; then
                    send_media_key "play"
                    echo "PAUSE DETECTED: Resumed PLAY on $DEVICE_NAME"
                fi
            fi
        fi

        sleep 0.3
    else
        if [ "$IN_BT" -eq 1 ] || [ "$DID_INIT_DISC" -eq 0 ]; then
            IN_BT=0
            DID_INIT_DISC=1
            DEVICE_NAME="Unknown"
            rm -f "$STATE_FILE"
            send_media_key "pause"
            set_zero_volume
            echo "DISCONNECTED: Paused media and set volume to 0"
        fi

        ensure_bt_enabled || true
        echo "DISCOVERING: Searching Bluetooth for random headphones/earbuds..."
        connect_random_bt_audio || true
        if ! poll_state || ! is_bt_audio_routed_from_poll; then
            sleep 0.3
        fi
    fi
done

close_rish_session
rm -f "$PID_FILE" "$STATE_FILE"
exit 0
