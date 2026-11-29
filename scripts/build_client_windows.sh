#!/usr/bin/env bash
# Builds only the 64-bit GUI client for Windows (the_river_client.exe),
# statically linked: with x86_64-w64-mingw32 when cross-compiling from Linux,
# or with g++ inside MSYS2 (used by CI and releases).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
source scripts/sources.sh

echo ">>> COMPILANDO CLIENTE THE RIVER (WINDOWS EXE) <<<"

if command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1; then
    CXX_BIN="x86_64-w64-mingw32-g++"
else
    CXX_BIN="g++"
fi

CLIENT_SRC="apps/client/ui_win32.cpp src/client/file_picker_win32.cpp src/client/image_preview_win32.cpp $CLIENT_CORE_SRC"
LIBS="-lgdi32 -lopengl32 -limm32 -lcomdlg32 -lole32 -lssl -lcrypto -lbcrypt -lws2_32 -lurlmon -lcrypt32 -ldwmapi -lgdiplus -lpthread"

echo ">>> Generando ejecutable: the_river_client.exe..."
"$CXX_BIN" -std=c++17 -O3 -o the_river_client.exe $CLIENT_SRC $COMMON_SRC $IMGUI_SRC $IMGUI_WIN32_SRC $LIBS $INCLUDES -static

echo ">>> OK: Cliente Windows (the_river_client.exe) generado."
