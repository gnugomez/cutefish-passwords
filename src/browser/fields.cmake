# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# The entry fields the browser protocol names, over the model alone: the
# views read them too, without the protocol. Included by each user, so a
# build without the browser layer still has it.
if(NOT TARGET passwords-browser-fields)
    add_library(passwords-browser-fields STATIC ${CMAKE_CURRENT_LIST_DIR}/entry_fields.cpp)
    target_link_libraries(passwords-browser-fields PUBLIC passwords-model)
    target_compile_options(passwords-browser-fields PRIVATE -Wall -Wextra)
endif()
