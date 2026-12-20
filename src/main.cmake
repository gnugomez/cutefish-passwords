# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

add_executable(cutefish-passwords src/main.cpp)
target_compile_definitions(cutefish-passwords PRIVATE PASSWORDS_VERSION="${PROJECT_VERSION}"
    PASSWORDS_EXECUTABLE_PATH="${CMAKE_INSTALL_FULL_BINDIR}/cutefish-passwords")
target_link_libraries(cutefish-passwords PRIVATE passwords-shell passwords-app-clipboard)
target_compile_options(cutefish-passwords PRIVATE -Wall -Wextra)

install(TARGETS cutefish-passwords RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

# A launch through the bus, as a second launch's call, starts the program.
install(FILES ${PROJECT_BINARY_DIR}/src/app/org.cutefish.Passwords.service
        DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/services)

cutefish_add_translations(cutefish-passwords SOURCES src DESKTOP_FILES cutefish-passwords.desktop)
install(FILES ${PROJECT_BINARY_DIR}/cutefish-passwords.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
