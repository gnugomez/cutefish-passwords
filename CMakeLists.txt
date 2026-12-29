# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

cmake_minimum_required(VERSION 3.16)

project(cutefish-passwords VERSION 0.1.0 LANGUAGES CXX) # x-release-please-version

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(GNUInstallDirs)
include(CTest)

# Optimized, with debug information, unless told otherwise: the fortified
# library calls below need optimization.
get_property(PASSWORDS_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(NOT CMAKE_BUILD_TYPE AND NOT PASSWORDS_MULTI_CONFIG)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "The type of build" FORCE)
endif()

# Hardening for this project's own code, each flag only where the compiler
# and linker take it: stack protector and stack clash checks, control-flow
# protection, the standard library's bounds checks, fortified library calls
# (optimized configurations only), a position-independent executable, and
# relocations read-only after start with no executable stack.
include(CheckCXXCompilerFlag)
include(CheckLinkerFlag OPTIONAL RESULT_VARIABLE PASSWORDS_CHECK_LINKER_FLAG)
include(CheckPIESupported)
foreach(flag -fstack-protector-strong -fstack-clash-protection -fcf-protection)
    string(MAKE_C_IDENTIFIER "PASSWORDS_HAS${flag}" variable)
    check_cxx_compiler_flag(${flag} ${variable})
    if(${variable})
        add_compile_options(${flag})
    endif()
endforeach()
add_compile_definitions(_GLIBCXX_ASSERTIONS)
add_compile_options("$<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-U_FORTIFY_SOURCE;-D_FORTIFY_SOURCE=3>")
check_pie_supported()
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(PASSWORDS_CHECK_LINKER_FLAG)
    foreach(flag -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
        string(MAKE_C_IDENTIFIER "PASSWORDS_HAS${flag}" variable)
        check_linker_flag(CXX ${flag} ${variable})
        if(${variable})
            add_link_options(${flag})
        endif()
    endforeach()
endif()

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
add_subdirectory(src/filedialog)
add_subdirectory(src/shell)

add_executable(${PROJECT_NAME} src/main.cpp)
target_compile_definitions(${PROJECT_NAME} PRIVATE PASSWORDS_VERSION="${PROJECT_VERSION}"
    PASSWORDS_EXECUTABLE_PATH="${CMAKE_INSTALL_FULL_BINDIR}/${PROJECT_NAME}"
    PASSWORDS_FILE_DIALOG_PATH="${CMAKE_INSTALL_FULL_LIBEXECDIR}/cutefish-passwords-file-dialog")
target_link_libraries(${PROJECT_NAME} PRIVATE passwords-shell passwords-app-clipboard)
target_compile_options(${PROJECT_NAME} PRIVATE -Wall -Wextra)

# The relay a browser starts, by the absolute path in its manifest.
add_executable(cutefish-passwords-browser-host src/browser/host_main.cpp)
target_link_libraries(cutefish-passwords-browser-host PRIVATE passwords-browser-host Cutefish::ToolkitBase)
target_compile_options(cutefish-passwords-browser-host PRIVATE -Wall -Wextra)

# The application's file dialogs, each in a process of its own that the
# desktop portal accepts as a caller.
add_executable(cutefish-passwords-file-dialog src/filedialog/helper_main.cpp)
target_link_libraries(cutefish-passwords-file-dialog PRIVATE passwords-filedialog)
target_compile_options(cutefish-passwords-file-dialog PRIVATE -Wall -Wextra)

install(TARGETS ${PROJECT_NAME} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS cutefish-passwords-browser-host cutefish-passwords-file-dialog
        RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})

# A second launch, the browser host and the keyring's activation start the
# application through the bus by this name.
configure_file(org.cutefish.Passwords.service.in ${CMAKE_CURRENT_BINARY_DIR}/org.cutefish.Passwords.service @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/org.cutefish.Passwords.service DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/services)

cutefish_add_translations(${PROJECT_NAME} SOURCES src DESKTOP_FILES cutefish-passwords.desktop)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/cutefish-passwords.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
# The application's icon, one picture for each size the icon theme has a
# directory for, drawn from appicon/cutefish-passwords.svg.
foreach(size 16 24 32 48 64 128 256 512)
    install(FILES appicon/${size}.png
            DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/${size}x${size}/apps
            RENAME cutefish-passwords.png)
endforeach()

# Unlocking with the login password asks the system's authorization
# service for this action, which the user's own password satisfies.
install(FILES org.cutefish.passwords.unlock.policy DESTINATION ${CMAKE_INSTALL_DATADIR}/polkit-1/actions)

# Whose words the passphrases are made of.
install(FILES src/vault/words/LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/${PROJECT_NAME} RENAME words)

if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
