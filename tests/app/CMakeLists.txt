# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# Each test on a session bus of its own, where the fakes own their names and
# the real session's services are out of reach.
find_program(DBUS_RUN_SESSION_EXECUTABLE dbus-run-session REQUIRED)
set(PASSWORDS_APP_TEST_LAUNCHER
    "${DBUS_RUN_SESSION_EXECUTABLE};--config-file=${CMAKE_CURRENT_SOURCE_DIR}/dbus-session.conf;--")

add_executable(passwords-app-tests
    clipboard_guard_test.cpp
    copies_test.cpp
    preferences_test.cpp
    service_test.cpp
    session_compat_test.cpp
    session_files_test.cpp
    session_hardware_test.cpp
    session_save_test.cpp
    session_test.cpp
    support.cpp
    system_events_test.cpp
    wipe_test.cpp
)
target_link_libraries(passwords-app-tests PRIVATE passwords-app PkgConfig::Botan GTest::gtest_main)
target_compile_options(passwords-app-tests PRIVATE -Wall -Wextra)
set_target_properties(passwords-app-tests PROPERTIES TEST_LAUNCHER "${PASSWORDS_APP_TEST_LAUNCHER}")
gtest_discover_tests(passwords-app-tests PROPERTIES LABELS logic)
