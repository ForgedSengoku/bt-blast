#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_FILE="$SCRIPT_DIR/jar/BtHelper.java"
BUILD_DIR="$SCRIPT_DIR/build/classes"
DIST_DIR="$SCRIPT_DIR/dist"
OUT_JAR="$DIST_DIR/bt_helper.jar"
MIN_API="${MIN_API:-26}"
DO_INSTALL=0
DO_CLEAN=0

for arg in "$@"; do
    case "$arg" in
        --install|-i) DO_INSTALL=1 ;;
        --clean|-c) DO_CLEAN=1 ;;
        --help|-h)
            echo "Usage: ./build.sh [--clean] [--install]"
            echo "  --clean, -c    Remove build/ and dist/bt_helper.jar before rebuilding"
            echo "  --install, -i  Install bt_blast.sh -> ~/bt_blast.sh and bt_helper.jar -> ~/.bt_helper.jar"
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

command -v javac >/dev/null 2>&1 || { echo "ERROR: javac not found (install openjdk-21 in Termux)" >&2; exit 1; }
command -v d8 >/dev/null 2>&1 || { echo "ERROR: d8 not found (install d8 in Termux)" >&2; exit 1; }
[ -f "$SRC_FILE" ] || { echo "ERROR: Missing source file: $SRC_FILE" >&2; exit 1; }

if [ "$DO_CLEAN" -eq 1 ]; then
    echo "Cleaning previous build artifacts..."
    rm -rf "$SCRIPT_DIR/build" "$OUT_JAR"
fi

mkdir -p "$BUILD_DIR" "$DIST_DIR"
rm -rf "$BUILD_DIR"/*

echo "[1/2] Compiling jar/BtHelper.java (Java 11 bytecode)..."
javac --release 11 -Xlint:unchecked -d "$BUILD_DIR" "$SRC_FILE"

echo "[2/2] Packaging DEX JAR with d8 (--min-api $MIN_API)..."
d8 --min-api "$MIN_API" --output "$OUT_JAR" "$BUILD_DIR"/*.class

SIZE=$(wc -c < "$OUT_JAR" | tr -d ' ')
echo "Built: $OUT_JAR ($SIZE bytes)"

if [ "$DO_INSTALL" -eq 1 ]; then
    cp "$OUT_JAR" "$HOME/.bt_helper.jar"
    cp "$SCRIPT_DIR/bt_blast.sh" "$HOME/bt_blast.sh"
    chmod +x "$HOME/bt_blast.sh"
    echo "Installed:"
    echo "  $HOME/.bt_helper.jar"
    echo "  $HOME/bt_blast.sh"
fi
