# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# The relay the browser starts: framing and a socket, nothing that could
# read a message.
add_library(passwords-browser-host STATIC
    framing.cpp
    host.cpp
    socket_location.cpp
)
target_include_directories(passwords-browser-host PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_compile_options(passwords-browser-host PRIVATE -Wall -Wextra)

# The entry fields the browser protocol names, over the model alone: the
# views read them too, without the protocol.
add_library(passwords-browser-fields STATIC entry_fields.cpp)
target_link_libraries(passwords-browser-fields PUBLIC passwords-model)
target_compile_options(passwords-browser-fields PRIVATE -Wall -Wextra)

# The protocol inside the application.
add_library(passwords-browser STATIC
    cbor.cpp
    client.cpp
    client_logins.cpp
    client_passkeys.cpp
    client_veiled.cpp
    codec.cpp
    display_text.cpp
    entry_access.cpp
    envelope.cpp
    known_database.cpp
    manifest.cpp
    passkey.cpp
    passkey_entry.cpp
    peer_process.cpp
    protocol.cpp
    public_suffix.cpp
    server.cpp
    session_store.cpp
    url_match.cpp
)
target_link_libraries(passwords-browser
    PUBLIC passwords-app passwords-browser-host passwords-browser-fields Cutefish::ToolkitBase PkgConfig::Botan
)
target_compile_options(passwords-browser PRIVATE -Wall -Wextra)
# Browsers start the host by the absolute path in the manifests.
target_compile_definitions(passwords-browser PRIVATE
    PASSWORDS_BROWSER_HOST_PATH="${CMAKE_INSTALL_FULL_LIBEXECDIR}/cutefish-passwords-browser-host")
