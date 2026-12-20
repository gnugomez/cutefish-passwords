# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

find_package(PkgConfig REQUIRED)
pkg_check_modules(Botan REQUIRED IMPORTED_TARGET GLOBAL botan-3)
find_package(EXPAT REQUIRED)
find_package(ZLIB REQUIRED)

add_library(passwords-kdbx STATIC
    block_stream.cpp
    bytes.cpp
    encoding.cpp
    gzip.cpp
    inner_header.cpp
    inner_stream.cpp
    kdbx.cpp
    kdf.cpp
    key.cpp
    outer_header.cpp
    payload_cipher.cpp
    variant_dictionary.cpp
    xml_node.cpp
    xml_reader.cpp
    xml_writer.cpp
)
target_link_libraries(passwords-kdbx
    PUBLIC passwords-model
    PRIVATE PkgConfig::Botan EXPAT::EXPAT ZLIB::ZLIB
)
target_compile_options(passwords-kdbx PRIVATE -Wall -Wextra)
