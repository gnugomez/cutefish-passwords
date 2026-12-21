# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# The controllers that connect the views to the session.
add_library(passwords-shell STATIC
    activity.cpp
    browsercontroller.cpp
    browserintegration.cpp
    browserprompter.cpp
    copying.cpp
    databasesettings.cpp
    desktopservices.cpp
    editingcontroller.cpp
    filedialogs.cpp
    importcontroller.cpp
    keyring.cpp
    keyringprompter.cpp
    keyringsetup.cpp
    keyringtext.cpp
    privatefile.cpp
    services.cpp
    settingscontroller.cpp
    syncsettings.cpp
    shell.cpp
    texts.cpp
    trash.cpp
    unlockprompt.cpp
    windowcontroller.cpp
)
target_link_libraries(passwords-shell PUBLIC passwords-ui passwords-app passwords-secrets passwords-browser passwords-filedialog-protocol
    Cutefish::Toolkit)
target_compile_options(passwords-shell PRIVATE -Wall -Wextra)
