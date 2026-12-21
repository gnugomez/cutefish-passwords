# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

add_executable(passwords-secrets-tests
    access_test.cpp
    crypto_test.cpp
    mapping_test.cpp
    program_test.cpp
)
target_link_libraries(passwords-secrets-tests PRIVATE passwords-secrets GTest::gtest_main)
target_compile_options(passwords-secrets-tests PRIVATE -Wall -Wextra)
gtest_discover_tests(passwords-secrets-tests PROPERTIES LABELS logic)

# Everything that talks over the bus runs on a session bus of its own,
# started for each test with no service directory: nothing installed can
# be started on it, and the user's own bus and keyring are never reached.
# The tests check that before they start.
find_program(DBUS_RUN_SESSION_EXECUTABLE dbus-run-session REQUIRED)
find_program(SECRETS_TEST_CLIENT_EXECUTABLE secret-tool)
add_executable(passwords-secrets-bus-tests
    access_server_test.cpp
    client_test.cpp
    fake_provider.cpp
    importer_test.cpp
    portal_test.cpp
    server_test.cpp
    session_store_test.cpp
    support.cpp
)
target_link_libraries(passwords-secrets-bus-tests PRIVATE passwords-secrets GTest::gtest_main)
target_compile_options(passwords-secrets-bus-tests PRIVATE -Wall -Wextra)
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
set_target_properties(passwords-secrets-bus-tests PROPERTIES TEST_LAUNCHER
    "${DBUS_RUN_SESSION_EXECUTABLE};--config-file=${CMAKE_CURRENT_SOURCE_DIR}/dbus-session.conf;--")
gtest_discover_tests(passwords-secrets-bus-tests PROPERTIES LABELS logic TIMEOUT 120)
