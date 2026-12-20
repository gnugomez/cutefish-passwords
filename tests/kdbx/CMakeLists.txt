# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

add_executable(passwords-kdbx-tests
    main.cpp
    support.cpp
    crafted.cpp
    encoding_test.cpp
    hostile_test.cpp
    key_test.cpp
    read_test.cpp
    roundtrip_test.cpp
    structure_test.cpp
    write_test.cpp
)
target_link_libraries(passwords-kdbx-tests PRIVATE passwords-kdbx PkgConfig::Botan GTest::gtest)
target_include_directories(passwords-kdbx-tests PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_compile_definitions(passwords-kdbx-tests PRIVATE
    PASSWORDS_KDBX_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
)
target_compile_options(passwords-kdbx-tests PRIVATE -Wall -Wextra)
gtest_discover_tests(passwords-kdbx-tests PROPERTIES LABELS logic DISCOVERY_TIMEOUT 60)
