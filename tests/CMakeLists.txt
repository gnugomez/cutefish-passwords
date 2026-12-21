# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

find_package(GTest REQUIRED)
include(GoogleTest)

set(PASSWORDS_TESTS_DIR ${CMAKE_CURRENT_SOURCE_DIR})

option(PASSWORDS_BENCHMARKS "Build the benchmarks, whose tests fail on a machine slower than expected" OFF)
set(PASSWORDS_CAPTURE_DIRECTORY "" CACHE PATH "Where the capture tests write their pictures; empty for no such tests")

# Each test runs apart from the running desktop (common/isolate.py, the
# toolkit's): its own user, mount and process namespaces, an empty /tmp and
# runtime directory, the account's home hidden behind an empty one, and a
# session bus of its own with no service directory, so nothing installed can
# be started on it. A write into the hidden home's configuration or data
# fails the test.
find_program(PASSWORDS_PYTHON python3 REQUIRED)
find_program(PASSWORDS_DBUS_RUN_SESSION dbus-run-session REQUIRED)
set(PASSWORDS_TEST_RECORD ${CMAKE_BINARY_DIR}/Testing/isolation)
set(PASSWORDS_TEST_KEEP --keep ${PROJECT_SOURCE_DIR} --keep ${CMAKE_BINARY_DIR})
if(PASSWORDS_CAPTURE_DIRECTORY)
    list(APPEND PASSWORDS_TEST_KEEP --keep ${PASSWORDS_CAPTURE_DIRECTORY})
endif()
set(CMAKE_TEST_LAUNCHER ${PASSWORDS_PYTHON} ${PASSWORDS_TESTS_DIR}/common/isolate.py ${PASSWORDS_TEST_KEEP}
    --watch .config --watch .local --watch .cache --record ${PASSWORDS_TEST_RECORD}/writes.log --
    ${PASSWORDS_DBUS_RUN_SESSION} --config-file=${PASSWORDS_TESTS_DIR}/common/dbus-session.conf --)

add_test(NAME isolation-start COMMAND ${PASSWORDS_PYTHON} ${PASSWORDS_TESTS_DIR}/common/isolate.py
    --start ${PASSWORDS_TEST_RECORD})
add_test(NAME isolation-check
    COMMAND ${PASSWORDS_PYTHON} ${PASSWORDS_TESTS_DIR}/common/isolate.py --check ${PASSWORDS_TEST_RECORD}/writes.log
        --since ${PASSWORDS_TEST_RECORD}/since --ctest ${CMAKE_CTEST_COMMAND} ${CMAKE_BINARY_DIR})
set_tests_properties(isolation-start PROPERTIES FIXTURES_SETUP isolation)
set_tests_properties(isolation-check PROPERTIES FIXTURES_CLEANUP isolation)

# Scratch directories and the private bus check, for every test.
add_library(passwords-test-common STATIC common/private_bus.cpp common/scratch_dir.cpp)
target_include_directories(passwords-test-common PUBLIC ${PASSWORDS_TESTS_DIR})
target_link_libraries(passwords-test-common PUBLIC passwords-model Cutefish::ToolkitBase GTest::gtest)
target_compile_options(passwords-test-common PRIVATE -Wall -Wextra)

# The mains: a bus test refuses to run anywhere but on the launcher's
# private bus; a scenario or layout test runs in a headless application.
foreach(form bus headless headless-bus)
    add_library(passwords-test-main-${form} STATIC common/main.cpp)
    target_link_libraries(passwords-test-main-${form} PUBLIC passwords-test-common)
    target_compile_options(passwords-test-main-${form} PRIVATE -Wall -Wextra)
endforeach()
target_compile_definitions(passwords-test-main-bus PRIVATE PASSWORDS_TEST_PRIVATE_BUS)
target_compile_definitions(passwords-test-main-headless PRIVATE PASSWORDS_TEST_HEADLESS)
target_compile_definitions(passwords-test-main-headless-bus PRIVATE PASSWORDS_TEST_HEADLESS PASSWORDS_TEST_PRIVATE_BUS)
target_link_libraries(passwords-test-main-headless PUBLIC Cutefish::Toolkit)
target_link_libraries(passwords-test-main-headless-bus PUBLIC Cutefish::Toolkit)

# passwords_add_test(<target> <logic|scenario|layout|benchmark> SOURCES ... LIBRARIES ...
#                    [BUS] [DISCOVERY_TIMEOUT <seconds>] [PROPERTIES <test properties>...])
# A logic test opens no window; a scenario or layout test drives one on the
# headless platform, one at a time; a benchmark runs alone. BUS: the test
# talks over the session bus, and its program refuses to run unless that is
# the launcher's private bus.
function(passwords_add_test target kind)
    cmake_parse_arguments(ARG "BUS" "DISCOVERY_TIMEOUT" "SOURCES;LIBRARIES;PROPERTIES" ${ARGN})
    if(kind STREQUAL "logic" OR kind STREQUAL "benchmark")
        set(main GTest::gtest_main)
        if(ARG_BUS)
            set(main passwords-test-main-bus)
        endif()
    elseif(kind STREQUAL "scenario" OR kind STREQUAL "layout")
        set(main passwords-test-main-headless)
        if(ARG_BUS)
            set(main passwords-test-main-headless-bus)
        endif()
    else()
        message(FATAL_ERROR "passwords_add_test: unknown kind ${kind}")
    endif()
    add_executable(${target} ${ARG_SOURCES})
    target_link_libraries(${target} PRIVATE ${ARG_LIBRARIES} passwords-test-common ${main})
    if(ARG_BUS)
        set_property(GLOBAL APPEND PROPERTY PASSWORDS_BUS_TESTS ${target})
    endif()
    target_compile_options(${target} PRIVATE -Wall -Wextra)
    set(properties LABELS ${kind} FIXTURES_REQUIRED isolation)
    if(kind STREQUAL "scenario" OR kind STREQUAL "layout")
        list(APPEND properties RESOURCE_LOCK passwords-ui)
    elseif(kind STREQUAL "benchmark")
        list(APPEND properties RUN_SERIAL TRUE)
    endif()
    if(NOT ARG_DISCOVERY_TIMEOUT)
        set(ARG_DISCOVERY_TIMEOUT 20)
    endif()
    gtest_discover_tests(${target} DISCOVERY_TIMEOUT ${ARG_DISCOVERY_TIMEOUT}
        PROPERTIES ${properties} ${ARG_PROPERTIES})
endfunction()

add_subdirectory(kdbx)
add_subdirectory(vault)
add_subdirectory(hardware)
add_subdirectory(app)
add_subdirectory(secrets)
add_subdirectory(browser)
add_subdirectory(ui)
add_subdirectory(filedialog)
add_subdirectory(shell)

# Each bus test program, started without its private bus, refuses to run
# any test.
get_property(bus_tests GLOBAL PROPERTY PASSWORDS_BUS_TESTS)
foreach(target IN LISTS bus_tests)
    add_test(NAME ${target}-refuses-another-bus
        COMMAND ${PASSWORDS_PYTHON} ${PASSWORDS_TESTS_DIR}/common/isolate.py ${PASSWORDS_TEST_KEEP}
            -- env -u DBUS_SESSION_BUS_ADDRESS $<TARGET_FILE:${target}>)
    set_tests_properties(${target}-refuses-another-bus PROPERTIES LABELS logic FIXTURES_REQUIRED isolation
        PASS_REGULAR_EXPRESSION "refusing to run: no session bus address")
endforeach()
