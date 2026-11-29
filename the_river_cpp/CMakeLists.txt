cmake_minimum_required(VERSION 3.16)

project(the_river_cpp LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)

pkg_check_modules(GLFW3 REQUIRED glfw3)
pkg_check_modules(OPENGL_GL REQUIRED gl)

add_library(sqlite3_obj OBJECT sqlite3.c)
target_compile_options(sqlite3_obj PRIVATE -O2)

add_library(river_common STATIC
    src/common/base64.cpp
    src/common/e2e_crypto.cpp
    src/common/scram.cpp
    src/common/secure_envelope.cpp
    src/common/security_utils.cpp
    src/common/shared_config.cpp
    src/common/net_transport.cpp
    src/common/protocol/messages.cpp
    src/common/protocol/wire.cpp
    src/common/tor_connection.cpp
)
target_include_directories(river_common PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(river_common PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)

add_library(river_server_core STATIC
    src/server/chat_server.cpp
    src/server/server_session.cpp
    src/server/handlers/admin_commands.cpp
    src/server/handlers/attachment_handlers.cpp
    src/server/handlers/auth_handlers.cpp
    src/server/handlers/messaging_handlers.cpp
    src/server/user_repository.cpp
)
target_include_directories(river_server_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}
)
target_link_libraries(river_server_core PUBLIC
    river_common
    $<TARGET_OBJECTS:sqlite3_obj>
    ${CMAKE_DL_LIBS}
)

add_executable(the_river_server server.cpp)
target_link_libraries(the_river_server PRIVATE river_server_core)

add_executable(the_river_admin admin_console.cpp)
target_include_directories(the_river_admin PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(the_river_admin PRIVATE river_common)

if(DEFINED ENV{TERMUX_VERSION} OR DEFINED ENV{PREFIX} AND ENV{PREFIX} MATCHES "com.termux")
    message(STATUS "Configuring build for Termux environment")
    set(CLIENT_ENTRY_SRC src/client/ui_termux.cpp)
    set(CLIENT_PLATFORM_SRCS
        src/client/file_picker_termux.cpp
        src/client/platform_open_termux.cpp
    )
else()
    message(STATUS "Configuring build for Linux Desktop environment")
    set(CLIENT_ENTRY_SRC src/client/ui_glfw.cpp)
    set(CLIENT_PLATFORM_SRCS
        src/client/file_picker_linux.cpp
    )
endif()

add_library(river_client_core STATIC
    src/client/app_ui.cpp
    src/client/attachment_utils.cpp
    src/client/chat_client.cpp
    src/client/chat_client_attachments.cpp
    src/client/chat_client_auth.cpp
    src/client/chat_client_keys.cpp
    src/client/chat_client_lines.cpp
    src/client/chat_client_private.cpp
    src/client/chat_state.cpp
    src/client/command_processor.cpp
    ${CLIENT_PLATFORM_SRCS}
    src/client/image_preview_linux.cpp
    src/client/platform_runtime.cpp
    src/client/ui_sections.cpp
    imgui_src/imgui.cpp
    imgui_src/imgui_draw.cpp
    imgui_src/imgui_tables.cpp
    imgui_src/imgui_widgets.cpp
    imgui_src/backends/imgui_impl_glfw.cpp
    imgui_src/backends/imgui_impl_opengl3.cpp
)
target_include_directories(river_client_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/imgui_src
    ${CMAKE_CURRENT_SOURCE_DIR}/imgui_src/backends
    ${GLFW3_INCLUDE_DIRS}
    ${OPENGL_GL_INCLUDE_DIRS}
)
target_compile_options(river_client_core PRIVATE
    ${GLFW3_CFLAGS_OTHER}
    ${OPENGL_GL_CFLAGS_OTHER}
)
target_link_directories(river_client_core PUBLIC
    ${GLFW3_LIBRARY_DIRS}
    ${OPENGL_GL_LIBRARY_DIRS}
)
target_link_libraries(river_client_core PUBLIC
    river_common
    ${GLFW3_LIBRARIES}
    ${OPENGL_GL_LIBRARIES}
    ${CMAKE_DL_LIBS}
)

add_executable(the_river_client ${CLIENT_ENTRY_SRC})
target_link_libraries(the_river_client PRIVATE river_client_core)

enable_testing()

add_executable(river_unit_tests
    tests/unit_tests.cpp
)
target_link_libraries(river_unit_tests PRIVATE river_common)
add_test(NAME river_unit_tests COMMAND river_unit_tests)

add_executable(river_crypto_tests
    tests/crypto_tests.cpp
)
target_link_libraries(river_crypto_tests PRIVATE river_common)
add_test(NAME river_crypto_tests COMMAND river_crypto_tests)

add_executable(river_integration_tests
    tests/integration_tests.cpp
)
target_link_libraries(river_integration_tests PRIVATE river_server_core)
add_test(NAME river_integration_tests COMMAND river_integration_tests)

# End-to-end tests (POSIX): drive the real server binary over TCP, and the real
# ChatClient through a local SOCKS5 shim against fake servers and the real
# server. No display or Tor needed; each picks free ports.
if(UNIX)
    add_executable(river_e2e_server_tests
        tests/e2e_server_tests.cpp
    )
    target_link_libraries(river_e2e_server_tests PRIVATE river_common)
    add_test(NAME river_e2e_server_tests
        COMMAND river_e2e_server_tests $<TARGET_FILE:the_river_server>)

    add_executable(river_e2e_client_tests
        tests/e2e_client_tests.cpp
    )
    target_link_libraries(river_e2e_client_tests PRIVATE river_client_core)
    add_test(NAME river_e2e_client_tests
        COMMAND river_e2e_client_tests $<TARGET_FILE:the_river_server>)

    set_tests_properties(river_e2e_server_tests river_e2e_client_tests PROPERTIES
        TIMEOUT 60
        LABELS e2e)
endif()
