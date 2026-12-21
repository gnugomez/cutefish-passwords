# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

passwords_add_test(passwords-kdbx-tests logic
    SOURCES
        support.cpp
        crafted.cpp
        encoding_test.cpp
        hostile_test.cpp
        key_test.cpp
        read_test.cpp
        roundtrip_test.cpp
        structure_test.cpp
        write_test.cpp
    LIBRARIES passwords-kdbx PkgConfig::Botan
    DISCOVERY_TIMEOUT 60)
target_compile_definitions(passwords-kdbx-tests PRIVATE PASSWORDS_KDBX_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
