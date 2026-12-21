# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# What the application and the file dialog helper say to each other.
add_library(passwords-filedialog-protocol STATIC protocol.cpp)
target_include_directories(passwords-filedialog-protocol PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_compile_options(passwords-filedialog-protocol PRIVATE -Wall -Wextra)

# The helper's portal call and its lifetime, without its main.
add_library(passwords-filedialog STATIC portal.cpp)
target_link_libraries(passwords-filedialog PUBLIC passwords-filedialog-protocol Cutefish::ToolkitBase)
target_compile_options(passwords-filedialog PRIVATE -Wall -Wextra)
