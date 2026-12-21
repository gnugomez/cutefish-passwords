# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

find_package(CutefishToolkit REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SECRETS_BOTAN REQUIRED IMPORTED_TARGET botan-3)
pkg_check_modules(SECRETS_SYSTEMD REQUIRED IMPORTED_TARGET libsystemd)

# The Secret Service from the open database, and the import from another
# provider.
add_library(passwords-secrets STATIC
    access.cpp
    caller.cpp
    crypto.cpp
    importer.cpp
    mapping.cpp
    program.cpp
    protocol.cpp
    server.cpp
    server_access.cpp
    server_collection.cpp
    server_portal.cpp
    server_service.cpp
    session_store.cpp
)
target_link_libraries(passwords-secrets
    PUBLIC passwords-app Cutefish::ToolkitBase
    PRIVATE PkgConfig::SECRETS_BOTAN PkgConfig::SECRETS_SYSTEMD
)
target_compile_options(passwords-secrets PRIVATE -Wall -Wextra)
