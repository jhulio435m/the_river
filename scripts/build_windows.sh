#!/usr/bin/env bash
# Cross-compiles server, admin console and a 32-bit GUI client for Windows
# with mingw-w64 (i686), statically linked. Set MINGW_OPENSSL_PREFIX if the
# mingw OpenSSL is not in the default search path.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
source scripts/sources.sh

echo ">>> COMPILANDO BACKEND WINDOWS (MINGW)..."

CC_BIN="i686-w64-mingw32-gcc"
CXX_BIN="i686-w64-mingw32-g++"

SSL_PREFIX="${MINGW_OPENSSL_PREFIX:-}"
SSL_FLAGS=""
if [ -n "$SSL_PREFIX" ]; then
    SSL_FLAGS="-I$SSL_PREFIX/include -L$SSL_PREFIX/lib"
fi
NET_LIBS="-lssl -lcrypto -lws2_32 -lurlmon -lcrypt32 -lbcrypt"

CLIENT_SRC="apps/client/ui_win32.cpp src/client/file_picker_win32.cpp src/client/image_preview_win32.cpp $CLIENT_CORE_SRC"

sqlite_object "$CC_BIN" build/sqlite3_win32.o

echo ">>> COMPILANDO SERVIDOR (the_river_server.exe)..."
"$CXX_BIN" -std=c++17 -O2 -o the_river_server.exe $SERVER_SRC $COMMON_SRC build/sqlite3_win32.o $NET_LIBS -static $SSL_FLAGS $INCLUDES

echo ">>> COMPILANDO CONSOLA ADMIN (the_river_admin.exe)..."
"$CXX_BIN" -std=c++17 -O2 -o the_river_admin.exe $ADMIN_SRC $COMMON_SRC $NET_LIBS -static $SSL_FLAGS $INCLUDES

echo ">>> COMPILANDO CLIENTE GUI 32-BIT (the_river_client_x86.exe)..."
"$CXX_BIN" -std=c++17 -O2 -mwindows -o the_river_client_x86.exe $CLIENT_SRC $COMMON_SRC $IMGUI_SRC $IMGUI_WIN32_SRC \
    -lopengl32 -lgdi32 -limm32 -ldwmapi -lcomdlg32 -lshell32 -lgdiplus $NET_LIBS -static $SSL_FLAGS $INCLUDES

echo ">>> PROCESO FINALIZADO."
