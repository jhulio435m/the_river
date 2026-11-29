# Source lists shared by every build script (CMakeLists.txt keeps its own).
# Paths are relative to the repository root: source this after cd'ing there.

COMMON_SRC="$(echo src/common/*.cpp src/common/protocol/*.cpp)"
SERVER_SRC="$(echo src/server/*.cpp src/server/handlers/*.cpp) apps/server/main.cpp"
ADMIN_SRC="apps/admin/main.cpp third_party/qrcodegen/qrcodegen.cpp"

# Client code shared by every platform; each script adds its entry point
# (apps/client/ui_*.cpp) and platform adapters.
CLIENT_CORE_SRC="$(echo src/client/chat_client*.cpp) src/client/app_ui.cpp src/client/attachment_utils.cpp \
src/client/chat_state.cpp src/client/command_processor.cpp src/client/platform_runtime.cpp src/client/ui_sections.cpp \
third_party/qrcodegen/qrcodegen.cpp"

IMGUI_SRC="third_party/imgui/imgui.cpp third_party/imgui/imgui_draw.cpp third_party/imgui/imgui_tables.cpp \
third_party/imgui/imgui_widgets.cpp third_party/imgui/backends/imgui_impl_opengl3.cpp"
IMGUI_GLFW_SRC="third_party/imgui/backends/imgui_impl_glfw.cpp"
IMGUI_WIN32_SRC="third_party/imgui/backends/imgui_impl_win32.cpp"

SQLITE_SRC="third_party/sqlite/sqlite3.c"

INCLUDES="-I./include -I. -I./third_party/imgui -I./third_party/imgui/backends -I./third_party/sqlite -I./third_party/stb -I./third_party/qrcodegen"

# SQLite is ~257k lines (~30 s to compile): build its object once into build/
# and reuse it while sqlite3.c is unchanged. Usage: sqlite_object <cc> <out.o>
sqlite_object() {
    mkdir -p build
    if [ ! -f "$2" ] || [ "$SQLITE_SRC" -nt "$2" ]; then
        echo ">>> COMPILANDO SQLITE (una sola vez, se reutiliza en $2)..."
        "$1" -O2 -c "$SQLITE_SRC" -o "$2"
    fi
}
