# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# A scratch database with sample entries, for the scenarios and pictures.
add_library(passwords-shell-sample STATIC sample.cpp)
target_link_libraries(passwords-shell-sample PUBLIC passwords-app-test-support passwords-vault)
target_compile_options(passwords-shell-sample PRIVATE -Wall -Wextra)

# What the shell works out without a window.
passwords_add_test(passwords-shell-logic-tests logic
    SOURCES logic_test.cpp trash_test.cpp
    LIBRARIES passwords-shell passwords-app-test-support)

# The application's side of the file dialogs, over a fake helper.
add_executable(passwords-fake-file-dialog fake_file_dialog.cpp)
target_link_libraries(passwords-fake-file-dialog PRIVATE passwords-filedialog-protocol)
target_compile_options(passwords-fake-file-dialog PRIVATE -Wall -Wextra)
passwords_add_test(passwords-shell-file-dialog-tests logic
    SOURCES filedialogs_test.cpp
    LIBRARIES passwords-shell passwords-app-test-support)
target_compile_definitions(passwords-shell-file-dialog-tests PRIVATE
    PASSWORDS_TEST_FAKE_FILE_DIALOG="$<TARGET_FILE:passwords-fake-file-dialog>")
add_dependencies(passwords-shell-file-dialog-tests passwords-fake-file-dialog)

# The whole application, headless, over a real session on scratch files.
passwords_add_test(passwords-shell-scenario-tests scenario
    SOURCES
        browse_test.cpp
        browser_bridge_test.cpp
        browser_veil_test.cpp
        database_settings_test.cpp
        edit_test.cpp
        fixture.cpp
        files_test.cpp
        flows_test.cpp
        hardware_test.cpp
        import_test.cpp
        lifecycle_test.cpp
        quick_unlock_test.cpp
        sync_test.cpp
    LIBRARIES passwords-shell passwords-shell-sample)

# The single instance's bus name.
passwords_add_test(passwords-shell-service-tests logic BUS
    SOURCES service_test.cpp
    LIBRARIES passwords-shell passwords-app-test-support)

# The keyring over the whole application.
find_program(SHELL_TEST_SECRET_CLIENT_EXECUTABLE secret-tool)
passwords_add_test(passwords-shell-keyring-tests scenario BUS
    SOURCES fixture.cpp keyring_browser_test.cpp keyring_quick_unlock_test.cpp keyring_test.cpp
    LIBRARIES passwords-shell passwords-shell-sample passwords-secrets-test-support
    PROPERTIES TIMEOUT 120)
if(SHELL_TEST_SECRET_CLIENT_EXECUTABLE)
    target_compile_definitions(passwords-shell-keyring-tests PRIVATE
        PASSWORDS_TEST_SECRET_CLIENT="${SHELL_TEST_SECRET_CLIENT_EXECUTABLE}")
endif()

# The wired window's states as pictures, from a scratch database, when a
# capture directory is given (see tests/ui/CMakeLists.txt).
add_executable(passwords-shell-capture capture.cpp)
target_link_libraries(passwords-shell-capture PRIVATE passwords-shell passwords-shell-sample)
target_compile_options(passwords-shell-capture PRIVATE -Wall -Wextra)
if(PASSWORDS_CAPTURE_DIRECTORY)
    add_test(NAME shell-capture COMMAND passwords-shell-capture ${PASSWORDS_CAPTURE_DIRECTORY} 1)
    add_test(NAME shell-capture-dark COMMAND passwords-shell-capture ${PASSWORDS_CAPTURE_DIRECTORY} 2 dark)
    add_test(NAME shell-capture-2x COMMAND passwords-shell-capture ${PASSWORDS_CAPTURE_DIRECTORY} 2)
    add_test(NAME shell-capture-dark-1x COMMAND passwords-shell-capture ${PASSWORDS_CAPTURE_DIRECTORY} 1 dark)
    set_tests_properties(shell-capture shell-capture-dark shell-capture-2x shell-capture-dark-1x PROPERTIES
                         LABELS capture RESOURCE_LOCK passwords-ui FIXTURES_REQUIRED isolation)
endif()
