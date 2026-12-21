# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# The application layer's test helpers: fake timers, watches and clipboard,
# a session over them, and another program writing the file. The shell's
# and the browser's tests use them too.
add_library(passwords-app-test-support STATIC support.cpp)
target_include_directories(passwords-app-test-support PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(passwords-app-test-support PUBLIC passwords-app passwords-test-common GTest::gtest)
target_compile_options(passwords-app-test-support PRIVATE -Wall -Wextra)

passwords_add_test(passwords-app-tests logic
    SOURCES
        clipboard_guard_test.cpp
        commands_test.cpp
        copies_test.cpp
        display_text_test.cpp
        hardening_test.cpp
        kept_key_test.cpp
        preferences_test.cpp
        session_compat_test.cpp
        session_files_test.cpp
        session_hardware_test.cpp
        session_import_test.cpp
        session_keys_test.cpp
        session_quick_test.cpp
        session_save_test.cpp
        session_test.cpp
        sync_test.cpp
        wipe_test.cpp
    LIBRARIES passwords-app-test-support PkgConfig::Botan)

# The single instance's name, the session's lock signals and the system's
# authorization, on the bus.
passwords_add_test(passwords-app-bus-tests logic BUS
    SOURCES bus_authorizer_test.cpp service_test.cpp system_events_test.cpp
    LIBRARIES passwords-app-test-support)

# The application itself, started as the desktop starts it, looked at from
# outside before it opens anything.
passwords_add_test(passwords-app-binary-tests logic
    SOURCES app_binary_test.cpp
    LIBRARIES passwords-test-common)
target_compile_definitions(passwords-app-binary-tests PRIVATE
    PASSWORDS_TEST_APP_BINARY="$<TARGET_FILE:cutefish-passwords>")
add_dependencies(passwords-app-binary-tests cutefish-passwords)
