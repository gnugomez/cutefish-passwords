# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# Challenge-response with hardware keys: the device protocol and the keys
# plugged in, with no knowledge of databases or of the event loop.
add_library(passwords-hardware STATIC
    keys.cpp
    otp_protocol.cpp
    software_keys.cpp
)
target_link_libraries(passwords-hardware
    PUBLIC passwords-model
    PRIVATE PkgConfig::Botan
)
if(PASSWORDS_HARDWARE_KEYS AND Libusb_FOUND)
    target_sources(passwords-hardware PRIVATE usb_keys.cpp)
    target_link_libraries(passwords-hardware PRIVATE PkgConfig::Libusb)
else()
    target_sources(passwords-hardware PRIVATE unsupported_keys.cpp)
endif()
target_compile_options(passwords-hardware PRIVATE -Wall -Wextra)
