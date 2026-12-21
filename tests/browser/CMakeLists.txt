# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

passwords_add_test(passwords-browser-tests logic
    SOURCES
        client_keyring_test.cpp
        client_test.cpp
        client_veil_test.cpp
        peer_process_test.cpp
        entry_access_test.cpp
        envelope_test.cpp
        manifest_test.cpp
        passkey_test.cpp
        url_match_test.cpp
    LIBRARIES passwords-browser passwords-app-test-support PkgConfig::Botan)

# Against a real session and socket. Nothing here needs the bus, but the
# session and the host could reach it.
passwords_add_test(passwords-browser-session-tests logic BUS
    SOURCES server_test.cpp
    LIBRARIES passwords-browser passwords-app-test-support)

# The relay, its start of the application with the starter given, and the
# program itself, started as a browser starts it.
passwords_add_test(passwords-browser-host-tests logic
    SOURCES host_binary_test.cpp host_test.cpp
    LIBRARIES passwords-browser-host)
target_compile_definitions(passwords-browser-host-tests PRIVATE
    PASSWORDS_TEST_HOST_BINARY="$<TARGET_FILE:cutefish-passwords-browser-host>")
add_dependencies(passwords-browser-host-tests cutefish-passwords-browser-host)
