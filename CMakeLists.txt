# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

cmake_minimum_required(VERSION 3.29)

project(cutefish-passwords VERSION 0.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(GNUInstallDirs)
include(CTest)

# The layers, each a directory under src/ with a CMakeLists.txt of its own
# and its tests under tests/<layer>. Naming fewer builds only those, which
# is how one layer is worked on while another does not build yet.
set(PASSWORDS_COMPONENTS "kdbx;vault;hardware;app;secrets;browser;ui;shell;main" CACHE STRING "The layers to build")

# The database in memory: headers only, shared by every layer.
add_library(passwords-model INTERFACE)
target_include_directories(passwords-model INTERFACE ${PROJECT_SOURCE_DIR}/src)

if(BUILD_TESTING)
    find_package(GTest REQUIRED)
    include(GoogleTest)
endif()

foreach(component IN LISTS PASSWORDS_COMPONENTS)
    if(component STREQUAL "main")
        if(EXISTS ${PROJECT_SOURCE_DIR}/src/main.cmake)
            include(src/main.cmake)
        endif()
        continue()
    endif()
    if(EXISTS ${PROJECT_SOURCE_DIR}/src/${component}/CMakeLists.txt)
        add_subdirectory(src/${component})
        if(BUILD_TESTING AND EXISTS ${PROJECT_SOURCE_DIR}/tests/${component}/CMakeLists.txt)
            add_subdirectory(tests/${component})
        endif()
    endif()
endforeach()
