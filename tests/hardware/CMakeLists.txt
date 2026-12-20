# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

add_executable(passwords-hardware-tests
    keys_test.cpp
    otp_protocol_test.cpp
    software_keys_test.cpp
)
target_link_libraries(passwords-hardware-tests PRIVATE passwords-hardware PkgConfig::Botan GTest::gtest_main)
target_compile_options(passwords-hardware-tests PRIVATE -Wall -Wextra)
gtest_discover_tests(passwords-hardware-tests PROPERTIES LABELS logic)
