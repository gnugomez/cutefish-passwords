# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

passwords_add_test(passwords-secrets-tests logic
    SOURCES
        access_test.cpp
        caller_test.cpp
        crypto_test.cpp
        mapping_test.cpp
        program_test.cpp
    LIBRARIES passwords-secrets)

# The provider, its clients and the import, over the bus.
add_library(passwords-secrets-test-support STATIC fake_provider.cpp support.cpp)
target_link_libraries(passwords-secrets-test-support PUBLIC passwords-secrets passwords-test-common GTest::gtest)
target_compile_options(passwords-secrets-test-support PRIVATE -Wall -Wextra)

find_program(SECRETS_TEST_CLIENT_EXECUTABLE secret-tool)
passwords_add_test(passwords-secrets-bus-tests logic BUS
    SOURCES
        access_server_test.cpp
        client_test.cpp
        importer_test.cpp
        portal_test.cpp
        server_test.cpp
        session_store_test.cpp
    LIBRARIES passwords-secrets-test-support
    PROPERTIES TIMEOUT 120)
# A program that starts the command-line client, copied by the tests under
# other names to be other programs.
add_executable(passwords-secrets-test-launcher launcher.cpp)
target_compile_options(passwords-secrets-test-launcher PRIVATE -Wall -Wextra)
add_dependencies(passwords-secrets-bus-tests passwords-secrets-test-launcher)
target_compile_definitions(passwords-secrets-bus-tests PRIVATE
    PASSWORDS_TEST_LAUNCHER="$<TARGET_FILE:passwords-secrets-test-launcher>")
if(SECRETS_TEST_CLIENT_EXECUTABLE)
    target_compile_definitions(passwords-secrets-bus-tests PRIVATE
        PASSWORDS_TEST_SECRET_CLIENT="${SECRETS_TEST_CLIENT_EXECUTABLE}")
endif()
