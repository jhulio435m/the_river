#!/usr/bin/env bash
# Builds server, admin console and GUI client for Linux (or Termux) into the
# repository root. Same result as the CMake build, without CMake.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
source scripts/sources.sh

echo ">>> COMPILANDO THE RIVER SUITE (LINUX)..."

check_dependency() {
    if ! command -v "$1" &> /dev/null; then
        echo "Error: $1 no está instalado."
        exit 1
    fi
}

check_lib() {
    if ! pkg-config --exists "$1"; then
        echo "Advertencia: pkg-config no encuentra $1. Se intentarán flags por defecto."
    fi
}

check_dependency "pkg-config"
check_lib "glfw3"
check_lib "openssl"
check_lib "gl"

CC_BIN="${CC:-gcc}"
CXX_BIN="${CXX:-g++}"
check_dependency "$CC_BIN"
check_dependency "$CXX_BIN"

PKG_CFLAGS="$(pkg-config --cflags glfw3 2>/dev/null || true)"
GLFW_LIBS="$(pkg-config --libs glfw3 2>/dev/null || echo -lglfw)"
OPENGL_LIBS="$(pkg-config --libs gl 2>/dev/null || echo -lGL)"
OPENSSL_LIBS="$(pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)"

if [[ -n "${TERMUX_VERSION:-}" || "${PREFIX:-}" == *"com.termux"* ]]; then
    echo ">>> ENTORNO DETECTADO: TERMUX"
    CLIENT_PLATFORM_SRC="apps/client/ui_termux.cpp src/client/file_picker_termux.cpp src/client/platform_open_termux.cpp"
else
    echo ">>> ENTORNO DETECTADO: LINUX DESKTOP"
    CLIENT_PLATFORM_SRC="apps/client/ui_glfw.cpp src/client/file_picker_linux.cpp"
fi
CLIENT_SRC="$CLIENT_PLATFORM_SRC $CLIENT_CORE_SRC src/client/image_preview_linux.cpp"

sqlite_object "$CC_BIN" build/sqlite3.o

echo ">>> COMPILANDO SERVIDOR..."
"$CXX_BIN" -std=c++17 -O2 -o the_river_server $SERVER_SRC $COMMON_SRC build/sqlite3.o -lpthread -ldl $OPENSSL_LIBS $INCLUDES

echo ">>> COMPILANDO CONSOLA ADMIN..."
"$CXX_BIN" -std=c++17 -O2 -o the_river_admin $ADMIN_SRC $COMMON_SRC -lpthread $OPENSSL_LIBS $INCLUDES

echo ">>> COMPILANDO CLIENTE GUI..."
# Nota desktop: requiere libglfw3-dev y zenity/kdialog o compatibles.
# Nota Termux: requiere glfw, Termux:X11 y termux-api para picker/apertura nativos.
"$CXX_BIN" -std=c++17 -O2 -o the_river_client $CLIENT_SRC $COMMON_SRC $IMGUI_SRC $IMGUI_GLFW_SRC \
    $GLFW_LIBS $OPENGL_LIBS -lpthread -ldl $OPENSSL_LIBS $INCLUDES $PKG_CFLAGS

echo ">>> PROCESO FINALIZADO."
