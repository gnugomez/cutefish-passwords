# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

find_package(PkgConfig REQUIRED)
pkg_check_modules(BOTAN REQUIRED IMPORTED_TARGET botan-3)

add_library(passwords-vault STATIC
    casefold.cpp
    digest.cpp
    editing.cpp
    generator.cpp
    merge.cpp
    search.cpp
    security.cpp
    storage.cpp
    totp.cpp
)
target_link_libraries(passwords-vault
    PUBLIC passwords-model passwords-kdbx
    PRIVATE PkgConfig::BOTAN
)
target_compile_options(passwords-vault PRIVATE -Wall -Wextra)
