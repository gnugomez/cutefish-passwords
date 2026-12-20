# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

find_package(CutefishToolkit REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(BOTAN REQUIRED IMPORTED_TARGET botan-3)

# The running session over the toolkit's base library only.
add_library(passwords-app STATIC
    clipboard_guard.cpp
    copies.cpp
    environment.cpp
    preferences.cpp
    service.cpp
    session.cpp
    session_hardware.cpp
    session_keys.cpp
    session_work.cpp
    system_events.cpp
    wipe.cpp
)
target_link_libraries(passwords-app
    PUBLIC passwords-vault passwords-hardware Cutefish::ToolkitBase
    PRIVATE PkgConfig::BOTAN
)
target_compile_options(passwords-app PRIVATE -Wall -Wextra)

# The clipboard guard's real clipboard, which needs the graphical library.
add_library(passwords-app-clipboard STATIC toolkit_clipboard.cpp)
target_link_libraries(passwords-app-clipboard PUBLIC passwords-app Cutefish::Toolkit)
target_compile_options(passwords-app-clipboard PRIVATE -Wall -Wextra)

# D-Bus activation of the single instance; main installs it.
configure_file(org.cutefish.Passwords.service.in ${CMAKE_CURRENT_BINARY_DIR}/org.cutefish.Passwords.service @ONLY)
