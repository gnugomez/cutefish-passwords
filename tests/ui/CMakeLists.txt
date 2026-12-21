# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

add_library(passwords-ui-sample STATIC support/sampledatabase.cpp)
target_include_directories(passwords-ui-sample PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(passwords-ui-sample PUBLIC passwords-model)
target_compile_options(passwords-ui-sample PRIVATE -Wall -Wextra)

# What the views show, worked out from the model: no toolkit, so no window
# can come in.
passwords_add_test(passwords-ui-logic-tests logic
    SOURCES
        logic/entrydetaildata_test.cpp
        logic/entryeditdata_test.cpp
        logic/entryrows_test.cpp
        logic/options_test.cpp
        logic/sidebaritems_test.cpp
    LIBRARIES passwords-ui-data passwords-ui-sample)

add_library(passwords-ui-fill STATIC support/browserfill.cpp)
target_link_libraries(passwords-ui-fill PUBLIC passwords-ui passwords-ui-sample)
target_compile_options(passwords-ui-fill PRIVATE -Wall -Wextra)

passwords_add_test(passwords-ui-scenario-tests scenario
    SOURCES
        scenarios/browser_test.cpp
        scenarios/browserprompt_test.cpp
        scenarios/detail_test.cpp
        scenarios/editor_test.cpp
        scenarios/quickaccess_test.cpp
        scenarios/unlock_test.cpp
        scenarios/views_test.cpp
        scenarios/window_test.cpp
    LIBRARIES passwords-ui-fill)

passwords_add_test(passwords-ui-layout-tests layout
    SOURCES layout/layout_test.cpp
    LIBRARIES passwords-ui-fill)

# Every view's states as pictures, at 1x and 2x, light and dark, when a
# capture directory is given:
#   cmake -DPASSWORDS_CAPTURE_DIRECTORY=<dir> ... && ctest -L capture
add_executable(passwords-ui-capture layout/capture.cpp layout/capture_views.cpp)
target_link_libraries(passwords-ui-capture PRIVATE passwords-ui-fill)
target_include_directories(passwords-ui-capture PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(passwords-ui-capture PRIVATE -Wall -Wextra)
if(PASSWORDS_CAPTURE_DIRECTORY)
    foreach(scale 1 2)
        add_test(NAME ui-capture-${scale} COMMAND passwords-ui-capture ${PASSWORDS_CAPTURE_DIRECTORY}/views ${scale})
        add_test(NAME ui-capture-${scale}-dark
                 COMMAND passwords-ui-capture ${PASSWORDS_CAPTURE_DIRECTORY}/views ${scale} dark)
        set_tests_properties(ui-capture-${scale} ui-capture-${scale}-dark PROPERTIES
                             LABELS capture RESOURCE_LOCK passwords-ui FIXTURES_REQUIRED isolation)
    endforeach()
endif()
