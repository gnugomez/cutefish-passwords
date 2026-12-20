# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

find_package(CutefishToolkit REQUIRED)

# The controllers that connect the views to the session.
add_library(passwords-shell STATIC
    activity.cpp
    browsercontroller.cpp
    browserintegration.cpp
    browserprompter.cpp
    copying.cpp
    desktopservices.cpp
    editingcontroller.cpp
    keyring.cpp
    keyringprompter.cpp
    keyringsetup.cpp
    privatefile.cpp
    quickaccesscontroller.cpp
    services.cpp
    settingscontroller.cpp
    shell.cpp
    texts.cpp
    unlockprompt.cpp
    windowcontroller.cpp
)
target_link_libraries(passwords-shell PUBLIC passwords-ui passwords-app passwords-secrets passwords-browser Cutefish::Toolkit)
target_compile_options(passwords-shell PRIVATE -Wall -Wextra)
