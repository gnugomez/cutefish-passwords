# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

cmake_minimum_required(VERSION 3.16)

project(cutefish-passwords VERSION 0.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(GNUInstallDirs)
include(CTest)

find_package(CutefishToolkit REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(Botan REQUIRED IMPORTED_TARGET botan-3)
pkg_check_modules(Systemd REQUIRED IMPORTED_TARGET libsystemd)
find_package(EXPAT REQUIRED)
find_package(ZLIB REQUIRED)

# Hardware keys reached over USB need libusb; without it, or with this off,
# the build has no hardware key support and says so where a key is needed.
option(PASSWORDS_HARDWARE_KEYS "Talk to hardware keys over USB (needs libusb-1.0)" ON)
if(PASSWORDS_HARDWARE_KEYS)
    pkg_check_modules(Libusb IMPORTED_TARGET libusb-1.0)
    if(NOT Libusb_FOUND)
        message(STATUS "libusb-1.0 not found: building without hardware key support")
    endif()
endif()

# Older build directories name the layers to build; every layer is built.
if(DEFINED PASSWORDS_COMPONENTS)
    message(STATUS "PASSWORDS_COMPONENTS (${PASSWORDS_COMPONENTS}) is no longer used: every layer is built")
    unset(PASSWORDS_COMPONENTS CACHE)
endif()

# The database in memory: headers only, shared by every layer.
add_library(passwords-model INTERFACE)
target_include_directories(passwords-model INTERFACE ${PROJECT_SOURCE_DIR}/src)

# The layers, in the order of docs/architecture.md, each a static library.
add_subdirectory(src/kdbx)
add_subdirectory(src/vault)
add_subdirectory(src/hardware)
add_subdirectory(src/app)
add_subdirectory(src/secrets)
add_subdirectory(src/browser)
add_subdirectory(src/ui)
add_subdirectory(src/shell)

add_executable(${PROJECT_NAME} src/main.cpp)
target_compile_definitions(${PROJECT_NAME} PRIVATE PASSWORDS_VERSION="${PROJECT_VERSION}"
    PASSWORDS_EXECUTABLE_PATH="${CMAKE_INSTALL_FULL_BINDIR}/${PROJECT_NAME}")
target_link_libraries(${PROJECT_NAME} PRIVATE passwords-shell passwords-app-clipboard)
target_compile_options(${PROJECT_NAME} PRIVATE -Wall -Wextra)

# The relay a browser starts, by the absolute path in its manifest.
add_executable(cutefish-passwords-browser-host src/browser/host_main.cpp)
target_link_libraries(cutefish-passwords-browser-host PRIVATE passwords-browser-host Cutefish::ToolkitBase)
target_compile_options(cutefish-passwords-browser-host PRIVATE -Wall -Wextra)

install(TARGETS ${PROJECT_NAME} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS cutefish-passwords-browser-host RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})

# A second launch, the browser host and the keyring's activation start the
# application through the bus by this name.
configure_file(org.cutefish.Passwords.service.in ${CMAKE_CURRENT_BINARY_DIR}/org.cutefish.Passwords.service @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/org.cutefish.Passwords.service DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/services)

cutefish_add_translations(${PROJECT_NAME} SOURCES src DESKTOP_FILES cutefish-passwords.desktop)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/cutefish-passwords.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
# The application's icon is a picture: one file for each size the icon
# theme has a directory for.
foreach(size 16 24 32 48 64 128 256 512)
    install(FILES appicon/${size}.png
            DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/${size}x${size}/apps
            RENAME cutefish-passwords.png)
endforeach()
# The icon's keys reach past its plate, which the desktop takes for a logo
# without one and draws on a plate of its own unless its icon theme has the
# icon too.
install(FILES appicon/512.png
        DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/Cutefish/apps/scalable
        RENAME cutefish-passwords.png)

# Unlocking with the login password asks the system's authorization
# service for this action, which the user's own password satisfies.
install(FILES org.cutefish.passwords.unlock.policy DESTINATION ${CMAKE_INSTALL_DATADIR}/polkit-1/actions)

if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
