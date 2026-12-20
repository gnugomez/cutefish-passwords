# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

find_package(CutefishToolkit REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(BROWSER_BOTAN REQUIRED IMPORTED_TARGET botan-3)

# The relay the browser starts: framing and a socket, nothing that could
# read a message.
add_library(passwords-browser-host STATIC
    framing.cpp
    host.cpp
    socket_location.cpp
)
target_include_directories(passwords-browser-host PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_compile_options(passwords-browser-host PRIVATE -Wall -Wextra)

add_executable(cutefish-passwords-browser-host host_main.cpp)
target_link_libraries(cutefish-passwords-browser-host PRIVATE passwords-browser-host Cutefish::ToolkitBase)
target_compile_options(cutefish-passwords-browser-host PRIVATE -Wall -Wextra)

include(${CMAKE_CURRENT_SOURCE_DIR}/fields.cmake)

# The protocol inside the application.
add_library(passwords-browser STATIC
    cbor.cpp
    client.cpp
    client_logins.cpp
    client_passkeys.cpp
    codec.cpp
    entry_access.cpp
    envelope.cpp
    manifest.cpp
    passkey.cpp
    passkey_entry.cpp
    protocol.cpp
    public_suffix.cpp
    server.cpp
    session_store.cpp
    url_match.cpp
)
target_link_libraries(passwords-browser
    PUBLIC passwords-app passwords-browser-host passwords-browser-fields Cutefish::ToolkitBase PkgConfig::BROWSER_BOTAN
)
target_compile_options(passwords-browser PRIVATE -Wall -Wextra)

# Browsers start the host by the absolute path in the manifests.
install(TARGETS cutefish-passwords-browser-host RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})
target_compile_definitions(passwords-browser PRIVATE
    PASSWORDS_BROWSER_HOST_PATH="${CMAKE_INSTALL_FULL_LIBEXECDIR}/cutefish-passwords-browser-host")
