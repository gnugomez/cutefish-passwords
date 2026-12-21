# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

add_library(passwords-vault STATIC
    casefold.cpp
    csv.cpp
    digest.cpp
    editing.cpp
    generator.cpp
    import.cpp
    merge.cpp
    removals.cpp
    search.cpp
    security.cpp
    storage.cpp
    totp.cpp
)
target_link_libraries(passwords-vault
    PUBLIC passwords-model passwords-kdbx
    PRIVATE PkgConfig::Botan
)
target_compile_options(passwords-vault PRIVATE -Wall -Wextra)
