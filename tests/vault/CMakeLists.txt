# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

add_executable(passwords-vault-tests
    casefold_test.cpp
    editing_test.cpp
    generator_test.cpp
    merge_test.cpp
    merge_property_test.cpp
    merge_rewrite_test.cpp
    search_test.cpp
    security_test.cpp
    storage_test.cpp
    totp_test.cpp
)
target_link_libraries(passwords-vault-tests PRIVATE passwords-vault GTest::gtest_main)
target_compile_options(passwords-vault-tests PRIVATE -Wall -Wextra)
gtest_discover_tests(passwords-vault-tests PROPERTIES LABELS logic)

# Timing, kept apart so that it runs alone and reports its own figures.
add_executable(passwords-vault-benchmark search_benchmark.cpp security_benchmark.cpp)
target_link_libraries(passwords-vault-benchmark PRIVATE passwords-vault GTest::gtest_main)
target_compile_options(passwords-vault-benchmark PRIVATE -Wall -Wextra)
gtest_discover_tests(passwords-vault-benchmark PROPERTIES LABELS benchmark RUN_SERIAL TRUE)
