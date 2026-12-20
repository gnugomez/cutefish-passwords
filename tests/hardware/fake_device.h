// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "hardware/otp_protocol.h"
#include "hardware/software_keys.h"

#include <botan/mac.h>

#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace passwords::hardware::test {

inline std::string hex(const uint8_t* data, size_t size)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < size; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0f]);
    }
    return out;
}

inline std::string hex(const otp::Report& report)
{
    return hex(report.data(), report.size());
}

inline std::string hex(std::string_view bytes)
{
    return hex(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
}

inline std::string unhex(std::string_view text)
{
    std::string out;
    for (size_t i = 0; i + 1 < text.size(); i += 2)
        out.push_back(char(std::stoi(std::string(text.substr(i, 2)), nullptr, 16)));
    return out;
}

// A key as its interface behaves, on the reports alone: it collects the
// frame written to it, checks its CRC, and serves the answer in slices,
// after a number of polls showing that it waits for a touch when asked to.
// Every report read and written is logged, "r:<hex>" or "w:<hex>".
class FakeDevice final : public otp::ReportTransport
{
public:
    bool readReport(otp::Report& report) override
    {
        if (unplugged || (unplugAfterReads >= 0 && reads >= unplugAfterReads))
            return false;
        ++reads;
        report.fill(0);
        report[1] = 5;
        report[2] = 4;
        report[3] = 3;
        report[4] = 7;
        report[5] = uint8_t(touchLevel & 0xff);
        report[6] = uint8_t(touchLevel >> 8);
        if (m_answer) {
            if (m_touchPolls > 0 || touchForever) {
                --m_touchPolls;
                report[7] = otp::kTouchWait | 15;
            } else if (m_touchPolls == 0 && touchTimesOut) {
                report[7] = 0;
            } else if (m_slice * 7 < m_answer->size()) {
                std::memcpy(report.data(), m_answer->data() + m_slice * 7, 7);
                report[7] = uint8_t(otp::kResponsePending | m_slice);
                ++m_slice;
            } else {
                report[7] = otp::kResponsePending;
            }
        }
        log.push_back("r:" + hex(report));
        return true;
    }

    bool writeReport(const otp::Report& report) override
    {
        if (unplugged)
            return false;
        log.push_back("w:" + hex(report));
        if (report[7] == otp::kDummyReport) {
            m_answer.reset();
            ++dummies;
            return true;
        }
        const size_t sequence = report[7] & otp::kSequenceMask;
        if (sequence == 0)
            m_frame.fill(0);
        std::memcpy(m_frame.data() + sequence * 7, report.data(), 7);
        if (sequence == 9)
            frameDone();
        return true;
    }

    void sleep(std::chrono::milliseconds duration) override { slept += duration; }

    // The frames received, whole.
    std::vector<std::string> frames;
    std::vector<std::string> log;
    SoftwareKeys::Key key{12345678, 2, unhex("101112131415161718191a1b1c1d1e1f20212223"), true, false};
    uint16_t touchLevel = otp::kSlot2Valid;
    // Polls that show the key waiting for a touch before it answers.
    int touchPolls = 0;
    bool touchForever = false;
    // After the touch polls, the key gives up instead of answering.
    bool touchTimesOut = false;
    bool corruptCrc = false;
    bool unplugged = false;
    int unplugAfterReads = -1;
    int reads = 0;
    int dummies = 0;
    std::chrono::milliseconds slept{0};

private:
    void frameDone()
    {
        frames.push_back(hex(m_frame.data(), m_frame.size()));
        const uint16_t crc = otp::crc16(m_frame.data(), 64);
        if (m_frame[65] != (crc & 0xff) || m_frame[66] != (crc >> 8))
            return;
        std::string answer;
        const uint8_t command = m_frame[64];
        if (command == otp::kCommandSerial) {
            answer = {char(key.serial >> 24), char(key.serial >> 16), char(key.serial >> 8), char(key.serial)};
        } else if (command == otp::kCommandHmacSlot2 || command == otp::kCommandHmacSlot1) {
            std::string message(reinterpret_cast<const char*>(m_frame.data()), 64);
            if (key.variableLength) {
                const char last = message.back();
                while (!message.empty() && message.back() == last)
                    message.pop_back();
            }
            auto mac = Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-1)");
            mac->set_key(reinterpret_cast<const uint8_t*>(key.secret.data()), key.secret.size());
            mac->update(reinterpret_cast<const uint8_t*>(message.data()), message.size());
            const Botan::secure_vector<uint8_t> digest = mac->final();
            answer.assign(reinterpret_cast<const char*>(digest.data()), digest.size());
            m_touchPolls = touchPolls;
        } else {
            return;
        }
        uint16_t check = uint16_t(~otp::crc16(reinterpret_cast<const uint8_t*>(answer.data()), answer.size()));
        if (corruptCrc)
            check ^= 1;
        answer.push_back(char(check & 0xff));
        answer.push_back(char(check >> 8));
        answer.resize((answer.size() + 6) / 7 * 7, '\0');
        m_answer = answer;
        m_slice = 0;
    }

    std::array<uint8_t, 70> m_frame{};
    std::optional<std::string> m_answer;
    size_t m_slice = 0;
    int m_touchPolls = 0;
};

} // namespace passwords::hardware::test
