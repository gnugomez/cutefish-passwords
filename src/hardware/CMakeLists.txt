# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

find_package(PkgConfig REQUIRED)
pkg_check_modules(BOTAN REQUIRED IMPORTED_TARGET botan-3)

# Hardware keys reached over USB need libusb; without it, or with this off,
# the build has no hardware key support and says so where a key is needed.
option(PASSWORDS_HARDWARE_KEYS "Talk to hardware keys over USB (needs libusb-1.0)" ON)
if(PASSWORDS_HARDWARE_KEYS)
    pkg_check_modules(LIBUSB IMPORTED_TARGET libusb-1.0)
    if(NOT LIBUSB_FOUND)
        message(STATUS "libusb-1.0 not found: building without hardware key support")
    endif()
endif()

# Challenge-response with hardware keys: the device protocol and the keys
# plugged in, with no knowledge of databases or of the event loop.
add_library(passwords-hardware STATIC
    keys.cpp
    otp_protocol.cpp
    software_keys.cpp
)
target_link_libraries(passwords-hardware
    PUBLIC passwords-model
    PRIVATE PkgConfig::BOTAN
)
if(PASSWORDS_HARDWARE_KEYS AND LIBUSB_FOUND)
    target_sources(passwords-hardware PRIVATE usb_keys.cpp)
    target_link_libraries(passwords-hardware PRIVATE PkgConfig::LIBUSB)
else()
    target_sources(passwords-hardware PRIVATE unsupported_keys.cpp)
endif()
target_compile_options(passwords-hardware PRIVATE -Wall -Wextra)
