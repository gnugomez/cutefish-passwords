# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# The arguments and the answer between the application and the helper.
passwords_add_test(passwords-filedialog-tests logic
    SOURCES protocol_test.cpp
    LIBRARIES passwords-filedialog-protocol)

# The helper's portal call in this process, and the helper itself, started
# as the application starts it, against a fake portal on the private bus.
passwords_add_test(passwords-filedialog-portal-tests logic BUS
    SOURCES helper_binary_test.cpp portal_test.cpp
    LIBRARIES passwords-filedialog)
target_compile_definitions(passwords-filedialog-portal-tests PRIVATE
    PASSWORDS_TEST_FILE_DIALOG_BINARY="$<TARGET_FILE:cutefish-passwords-file-dialog>")
add_dependencies(passwords-filedialog-portal-tests cutefish-passwords-file-dialog)
