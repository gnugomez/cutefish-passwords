# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# What the views show, worked out from the model: no toolkit, so the logic
# tests reach it without a window.
add_library(passwords-ui-data STATIC
    entrydetaildata.cpp
    entryeditdata.cpp
    entryrows.cpp
    generatoroptions.cpp
    preferencesdata.cpp
    sidebaritems.cpp
)
target_link_libraries(passwords-ui-data PUBLIC passwords-model passwords-vault passwords-browser-fields)
target_compile_options(passwords-ui-data PRIVATE -Wall -Wextra)

# The glyphs, built in.
file(GLOB PASSWORDS_ICONS CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/icons/*.svg)
set(PASSWORDS_EMBEDDED ${CMAKE_CURRENT_BINARY_DIR}/icons.cpp)
# A list would be split into separate arguments on the way to the script.
string(REPLACE ";" "|" PASSWORDS_ICON_LIST "${PASSWORDS_ICONS}")
add_custom_command(OUTPUT ${PASSWORDS_EMBEDDED}
    COMMAND ${CMAKE_COMMAND} -DOUTPUT=${PASSWORDS_EMBEDDED}
            -DFILES=${PASSWORDS_ICON_LIST} -P ${PROJECT_SOURCE_DIR}/cmake/EmbedIcons.cmake
    DEPENDS ${PASSWORDS_ICONS} ${PROJECT_SOURCE_DIR}/cmake/EmbedIcons.cmake
    VERBATIM)

add_library(passwords-ui STATIC
    browserprompt.cpp
    browserspage.cpp
    browserview.cpp
    changepassworddialog.cpp
    classpicker.cpp
    currentpassworddialog.cpp
    databasegeneralpage.cpp
    databasesecuritypage.cpp
    detailrows.cpp
    dialogs.cpp
    entrydetail.cpp
    entryeditor.cpp
    entrylist.cpp
    filespage.cpp
    formrows.cpp
    generalpage.cpp
    generatorview.cpp
    hardwarekeydialog.cpp
    importdialog.cpp
    importexportpage.cpp
    keyringview.cpp
    newdatabasedialog.cpp
    pairingspage.cpp
    passwordswindow.cpp
    passwordtext.cpp
    settingsrows.cpp
    settingswindow.cpp
    sidebar.cpp
    style.cpp
    syncpage.cpp
    unlockform.cpp
    unlockview.cpp
    welcomeview.cpp
    widgets.cpp
    ${PASSWORDS_EMBEDDED}
)
# The generated source includes "icons.h" by that name.
target_include_directories(passwords-ui PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(passwords-ui PUBLIC passwords-ui-data passwords-model Cutefish::Toolkit)
target_compile_options(passwords-ui PRIVATE -Wall -Wextra)
