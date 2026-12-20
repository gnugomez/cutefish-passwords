# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

find_package(PkgConfig REQUIRED)
pkg_check_modules(BROWSER_TEST_BOTAN REQUIRED IMPORTED_TARGET botan-3)

add_executable(passwords-browser-tests
    client_test.cpp
    entry_access_test.cpp
    envelope_test.cpp
    manifest_test.cpp
    passkey_test.cpp
    url_match_test.cpp
)
target_link_libraries(passwords-browser-tests PRIVATE passwords-browser PkgConfig::BROWSER_TEST_BOTAN GTest::gtest_main)
target_compile_options(passwords-browser-tests PRIVATE -Wall -Wextra)
gtest_discover_tests(passwords-browser-tests PROPERTIES LABELS logic)

# Against a real session, which (as in the app's own tests) runs on a
# session bus of its own.
find_program(DBUS_RUN_SESSION_EXECUTABLE dbus-run-session REQUIRED)
add_executable(passwords-browser-session-tests
    ../app/support.cpp
    server_test.cpp
)
target_link_libraries(passwords-browser-session-tests PRIVATE passwords-browser GTest::gtest_main)
target_compile_options(passwords-browser-session-tests PRIVATE -Wall -Wextra)
set_target_properties(passwords-browser-session-tests PROPERTIES TEST_LAUNCHER
    "${DBUS_RUN_SESSION_EXECUTABLE};--config-file=${PROJECT_SOURCE_DIR}/tests/app/dbus-session.conf;--")
gtest_discover_tests(passwords-browser-session-tests PROPERTIES LABELS logic)
