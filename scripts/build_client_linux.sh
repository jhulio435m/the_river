#!/usr/bin/env bash
# Builds only the GUI client for Linux desktop into the repository root.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
source scripts/sources.sh

echo ">>> COMPILANDO CLIENTE THE RIVER (LINUX DESKTOP) <<<"

CXX_BIN="${CXX:-g++}"
PKG_CFLAGS="$(pkg-config --cflags glfw3 2>/dev/null || true)"
GLFW_LIBS="$(pkg-config --libs glfw3 2>/dev/null || echo -lglfw)"
OPENGL_LIBS="$(pkg-config --libs gl 2>/dev/null || echo -lGL)"
OPENSSL_LIBS="$(pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)"

CLIENT_SRC="apps/client/ui_glfw.cpp src/client/file_picker_linux.cpp src/client/image_preview_linux.cpp $CLIENT_CORE_SRC"

echo ">>> Generando binario: the_river_client..."
"$CXX_BIN" -std=c++17 -O3 -o the_river_client $CLIENT_SRC $COMMON_SRC $IMGUI_SRC $IMGUI_GLFW_SRC \
    $GLFW_LIBS $OPENGL_LIBS -lpthread -ldl $OPENSSL_LIBS $INCLUDES $PKG_CFLAGS

echo ">>> OK: Cliente Linux compilado."
