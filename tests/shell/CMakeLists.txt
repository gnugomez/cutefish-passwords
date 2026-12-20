# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# The application layer's test helpers: scratch folders, fake timers,
# watches and clipboard, and another program writing the file.
add_library(passwords-shell-support STATIC ${PROJECT_SOURCE_DIR}/tests/app/support.cpp)
target_include_directories(passwords-shell-support PUBLIC ${PROJECT_SOURCE_DIR}/tests/app)
target_link_libraries(passwords-shell-support PUBLIC passwords-app GTest::gtest)

# The whole application, headless, over a real session on scratch files.
add_executable(passwords-shell-scenario-tests
    main.cpp
    browse_test.cpp
    browser_bridge_test.cpp
    edit_test.cpp
    fixture.cpp
    files_test.cpp
    flows_test.cpp
    hardware_test.cpp
    lifecycle_test.cpp
    logic_test.cpp
)
target_link_libraries(passwords-shell-scenario-tests PRIVATE passwords-shell passwords-shell-sample GTest::gtest)
target_compile_options(passwords-shell-scenario-tests PRIVATE -Wall -Wextra)
gtest_discover_tests(passwords-shell-scenario-tests PROPERTIES LABELS scenario RESOURCE_LOCK passwords-ui)

# The single instance's bus name, on a private bus.
find_program(DBUS_RUN_SESSION_EXECUTABLE dbus-run-session REQUIRED)
add_executable(passwords-shell-service-tests service_test.cpp)
target_link_libraries(passwords-shell-service-tests PRIVATE passwords-shell passwords-shell-support GTest::gtest_main)
target_compile_options(passwords-shell-service-tests PRIVATE -Wall -Wextra)
set_target_properties(passwords-shell-service-tests PROPERTIES TEST_LAUNCHER
    "${DBUS_RUN_SESSION_EXECUTABLE};--config-file=${PROJECT_SOURCE_DIR}/tests/app/dbus-session.conf;--")
gtest_discover_tests(passwords-shell-service-tests PROPERTIES LABELS logic)

# The wired window's states as pictures, from a scratch database; run as the
# shell-capture test when a directory is given:
#   cmake -DPASSWORDS_CAPTURE_DIRECTORY=<dir> ... && ctest -R shell-capture
add_library(passwords-shell-sample STATIC sample.cpp)
target_link_libraries(passwords-shell-sample PUBLIC passwords-shell-support passwords-vault)
target_compile_options(passwords-shell-sample PRIVATE -Wall -Wextra)
add_executable(passwords-shell-capture capture.cpp)
target_link_libraries(passwords-shell-capture PRIVATE passwords-shell passwords-shell-sample)
target_compile_options(passwords-shell-capture PRIVATE -Wall -Wextra)
set(PASSWORDS_CAPTURE_DIRECTORY "" CACHE PATH "Where the shell-capture test writes its pictures; empty for no such test")
if(PASSWORDS_CAPTURE_DIRECTORY)
    add_test(NAME shell-capture COMMAND passwords-shell-capture ${PASSWORDS_CAPTURE_DIRECTORY} 1)
    add_test(NAME shell-capture-dark COMMAND passwords-shell-capture ${PASSWORDS_CAPTURE_DIRECTORY} 2 dark)
    add_test(NAME shell-capture-2x COMMAND passwords-shell-capture ${PASSWORDS_CAPTURE_DIRECTORY} 2)
    add_test(NAME shell-capture-dark-1x COMMAND passwords-shell-capture ${PASSWORDS_CAPTURE_DIRECTORY} 1 dark)
    set_tests_properties(shell-capture shell-capture-dark shell-capture-2x shell-capture-dark-1x
                         PROPERTIES LABELS capture RESOURCE_LOCK passwords-ui)
endif()

# The keyring over the whole application, on a session bus of its own
# started for each test with no service directory, as the secrets layer's
# bus tests run: the user's own bus and keyring are never reached, which
# each test checks before it starts.
find_program(SHELL_TEST_SECRET_CLIENT_EXECUTABLE secret-tool)
add_executable(passwords-shell-keyring-tests
    main.cpp
    fixture.cpp
    keyring_test.cpp
    ${PROJECT_SOURCE_DIR}/tests/secrets/fake_provider.cpp
    ${PROJECT_SOURCE_DIR}/tests/secrets/support.cpp
)
target_link_libraries(passwords-shell-keyring-tests PRIVATE passwords-shell passwords-shell-sample GTest::gtest)
target_compile_options(passwords-shell-keyring-tests PRIVATE -Wall -Wextra)
if(SHELL_TEST_SECRET_CLIENT_EXECUTABLE)
    target_compile_definitions(passwords-shell-keyring-tests PRIVATE
        PASSWORDS_TEST_SECRET_CLIENT="${SHELL_TEST_SECRET_CLIENT_EXECUTABLE}")
endif()
set_target_properties(passwords-shell-keyring-tests PROPERTIES TEST_LAUNCHER
    "${DBUS_RUN_SESSION_EXECUTABLE};--config-file=${PROJECT_SOURCE_DIR}/tests/secrets/dbus-session.conf;--")
gtest_discover_tests(passwords-shell-keyring-tests PROPERTIES LABELS scenario RESOURCE_LOCK passwords-ui TIMEOUT 120)
