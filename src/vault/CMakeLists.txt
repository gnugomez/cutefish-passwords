# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# The passphrases' words, built in.
set(PASSWORDS_WORD_LISTS ${CMAKE_CURRENT_SOURCE_DIR}/words)
set(PASSWORDS_WORDS ${CMAKE_CURRENT_BINARY_DIR}/words.cpp)
add_custom_command(OUTPUT ${PASSWORDS_WORDS}
    COMMAND ${CMAKE_COMMAND} -DOUTPUT=${PASSWORDS_WORDS} -DDIRECTORY=${PASSWORDS_WORD_LISTS}
            -P ${PROJECT_SOURCE_DIR}/cmake/EmbedWords.cmake
    DEPENDS ${PASSWORDS_WORD_LISTS}/long.txt ${PASSWORDS_WORD_LISTS}/short.txt
            ${PASSWORDS_WORD_LISTS}/distinct.txt ${PROJECT_SOURCE_DIR}/cmake/EmbedWords.cmake
    VERBATIM)

add_library(passwords-vault STATIC
    casefold.cpp
    csv.cpp
    digest.cpp
    editing.cpp
    generator.cpp
    import.cpp
    merge.cpp
    passphrase.cpp
    removals.cpp
    search.cpp
    security.cpp
    storage.cpp
    totp.cpp
    ${PASSWORDS_WORDS}
)
target_link_libraries(passwords-vault
    PUBLIC passwords-model passwords-kdbx
    PRIVATE PkgConfig::Botan
)
target_compile_options(passwords-vault PRIVATE -Wall -Wextra)
