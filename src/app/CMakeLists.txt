# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# The running session over the toolkit's base library only.
add_library(passwords-app STATIC
    bus_authorizer.cpp
    clipboard_guard.cpp
    command_runner.cpp
    commands.cpp
    copies.cpp
    display_text.cpp
    environment.cpp
    kernel_keyring.cpp
    preferences.cpp
    process_descriptor.cpp
    service.cpp
    session.cpp
    session_database.cpp
    session_hardware.cpp
    session_import.cpp
    session_keys.cpp
    session_quick.cpp
    session_sync.cpp
    session_work.cpp
    sync.cpp
    system_events.cpp
    wipe.cpp
)
target_link_libraries(passwords-app
    PUBLIC passwords-vault passwords-hardware Cutefish::ToolkitBase
    PRIVATE PkgConfig::Botan
)
target_compile_options(passwords-app PRIVATE -Wall -Wextra)

# The clipboard guard's real clipboard, which needs the graphical library.
add_library(passwords-app-clipboard STATIC toolkit_clipboard.cpp)
target_link_libraries(passwords-app-clipboard PUBLIC passwords-app Cutefish::Toolkit)
target_compile_options(passwords-app-clipboard PRIVATE -Wall -Wextra)
