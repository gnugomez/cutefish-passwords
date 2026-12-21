// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "hardware/keys.h"
#include "hardware/otp_protocol.h"

#include <libusb.h>

#include <botan/system_rng.h>

#include <algorithm>
#include <array>
#include <filesystem>
#include <mutex>
#include <thread>

// The keys over USB through libusb, as the other programs reach them by
// default: HID feature reports as class requests on interface 0, the
// keyboard interface, which the kernel's driver lends while it is claimed.
// The user needs read and write access to the key's USB device node; the
// system's rules grant it to the seat's user for a key that also shows
// its smart card interface, as keys do as shipped.
namespace passwords::hardware {

namespace {

constexpr uint16_t kVendor = 0x1050;
// Products with the one-time-password interface on.
constexpr std::array<uint16_t, 10> kProducts{0x0010, 0x0110, 0x0111, 0x0114, 0x0116,
                                             0x0401, 0x0403, 0x0405, 0x0407, 0x0410};
constexpr int kInterface = 0;
// Class requests to an interface, in and out.
constexpr uint8_t kRequestIn = 0xa1;
constexpr uint8_t kRequestOut = 0x21;
constexpr uint8_t kGetReport = 0x01;
constexpr uint8_t kSetReport = 0x09;
constexpr uint16_t kFeatureReport = 0x0300;
constexpr unsigned kTransferTimeout = 1000;

class UsbTransport final : public otp::ReportTransport
{
public:
    explicit UsbTransport(libusb_device_handle* handle) : m_handle(handle) {}

    bool readReport(otp::Report& report) override
    {
        const int count = libusb_control_transfer(
            m_handle, kRequestIn, kGetReport,
            kFeatureReport, kInterface, report.data(), uint16_t(report.size()), kTransferTimeout);
        return count == int(report.size());
    }

    bool writeReport(const otp::Report& report) override
    {
        otp::Report copy = report;
        const int count = libusb_control_transfer(
            m_handle, kRequestOut, kSetReport,
            kFeatureReport, kInterface, copy.data(), uint16_t(copy.size()), kTransferTimeout);
        copy.fill(0);
        return count == int(report.size());
    }

    void sleep(std::chrono::milliseconds duration) override { std::this_thread::sleep_for(duration); }

private:
    libusb_device_handle* m_handle;
};

// A key opened with its keyboard interface claimed; released and closed
// when it goes, which gives the interface back to the kernel's driver.
// libusb reattaches the driver it detached on release; where that did not
// happen (release failed, or auto-detach is not supported) the driver is
// attached here, so that the key keeps typing its one-time codes. Not
// covered by tests: that needs a key plugged in.
class OpenKey
{
public:
    OpenKey(libusb_device* device, int& error)
    {
        error = libusb_open(device, &m_handle);
        if (error != 0) {
            m_handle = nullptr;
            return;
        }
        m_driverWasActive = libusb_kernel_driver_active(m_handle, kInterface) == 1;
        if (libusb_set_auto_detach_kernel_driver(m_handle, 1) != LIBUSB_SUCCESS && m_driverWasActive)
            libusb_detach_kernel_driver(m_handle, kInterface);
        error = libusb_claim_interface(m_handle, kInterface);
        m_claimed = error == 0;
    }
    ~OpenKey()
    {
        if (m_claimed)
            libusb_release_interface(m_handle, kInterface);
        if (m_handle && m_driverWasActive && libusb_kernel_driver_active(m_handle, kInterface) == 0)
            libusb_attach_kernel_driver(m_handle, kInterface);
        if (m_handle)
            libusb_close(m_handle);
    }

    OpenKey(const OpenKey&) = delete;
    OpenKey& operator=(const OpenKey&) = delete;

    bool isOpen() const { return m_claimed; }
    libusb_device_handle* handle() const { return m_handle; }

private:
    libusb_device_handle* m_handle = nullptr;
    bool m_claimed = false;
    bool m_driverWasActive = false;
};

class UsbKeys final : public HardwareKeys
{
public:
    UsbKeys()
    {
        if (libusb_init_context(&m_context, nullptr, 0) != 0)
            m_context = nullptr;
    }
    ~UsbKeys() override
    {
        if (m_context)
            libusb_exit(m_context);
    }

    std::vector<KeyInfo> list() override
    {
        std::vector<KeyInfo> keys;
        forEachKey([&](UsbTransport& transport) {
            const std::optional<otp::Status> status = otp::readStatus(transport);
            if (!status)
                return false;
            KeyInfo info;
            info.versionMajor = status->versionMajor;
            info.versionMinor = status->versionMinor;
            info.versionBuild = status->versionBuild;
            Error error = Error::None;
            info.serial = otp::readSerial(transport, error).value_or(0);
            for (SlotInfo& slot : info.slots) {
                if (!status->slotValid(slot.number))
                    continue;
                std::string probe(1, '\0');
                Botan::system_rng().randomize(reinterpret_cast<uint8_t*>(probe.data()), probe.size());
                Interaction interaction;
                interaction.mayBlock = false;
                const Response response = otp::challengeHmac(transport, slot.number, probe, interaction);
                slot.challengeResponse = response.error == Error::None || response.error == Error::WouldBlock;
                slot.needsTouch = response.error == Error::WouldBlock;
            }
            keys.push_back(info);
            return false;
        });
        return keys;
    }

    Response challenge(const KeySlot& key, std::string_view challenge, const Interaction& interaction) override
    {
        Response response;
        response.error = Error::NoKey;
        bool sawSlotless = false;
        const Error opening = forEachKey([&](UsbTransport& transport) {
            Error error = Error::None;
            const uint32_t serial = otp::readSerial(transport, error).value_or(0);
            if (key.serial != 0 && serial != key.serial)
                return false;
            Response answer = otp::challengeHmac(transport, key.slot, challenge, interaction);
            if (answer.error == Error::NotConfigured && key.serial == 0) {
                sawSlotless = true;
                return false;
            }
            answer.serial = serial;
            response = std::move(answer);
            return true;
        });
        if (response.error == Error::NoKey) {
            if (sawSlotless)
                response.error = Error::NotConfigured;
            else if (opening != Error::None)
                response.error = opening;
        }
        return response;
    }

    std::vector<std::string> deviceDirectories() const override
    {
        std::vector<std::string> directories{"/dev/bus/usb"};
        std::error_code error;
        for (const auto& entry : std::filesystem::directory_iterator("/dev/bus/usb", error)) {
            if (entry.is_directory(error))
                directories.push_back(entry.path().string());
        }
        return directories;
    }

private:
    // Opens each key in turn until `visit` returns true. Returns why no key
    // could be opened, when one could not.
    template<typename Visit>
    Error forEachKey(Visit visit)
    {
        std::lock_guard lock(m_mutex);
        if (!m_context)
            return Error::Failed;
        libusb_device** devices = nullptr;
        const ssize_t count = libusb_get_device_list(m_context, &devices);
        Error opening = Error::None;
        for (ssize_t i = 0; i < count; ++i) {
            libusb_device_descriptor descriptor{};
            if (libusb_get_device_descriptor(devices[i], &descriptor) != 0 || descriptor.idVendor != kVendor
                || std::find(kProducts.begin(), kProducts.end(), descriptor.idProduct) == kProducts.end())
                continue;
            int error = 0;
            OpenKey key(devices[i], error);
            if (!key.isOpen()) {
                if (opening == Error::None)
                    opening = error == LIBUSB_ERROR_ACCESS ? Error::AccessDenied : Error::Failed;
                continue;
            }
            UsbTransport transport(key.handle());
            if (visit(transport))
                break;
        }
        if (devices)
            libusb_free_device_list(devices, 1);
        return opening;
    }

    libusb_context* m_context = nullptr;
    std::mutex m_mutex;
};

} // namespace

std::unique_ptr<HardwareKeys> systemKeys()
{
    return std::make_unique<UsbKeys>();
}

} // namespace passwords::hardware
