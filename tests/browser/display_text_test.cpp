// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/display_text.h"
#include "browser/peer_process.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace passwords::browser;

TEST(DisplayText, PlainTextIsKept)
{
    EXPECT_EQ(displayText("alice@example.com"), "alice@example.com");
    EXPECT_EQ(displayText("Zoë – Ünïcode ✓"), "Zoë – Ünïcode ✓");
    EXPECT_EQ(displayText(""), "");
}

TEST(DisplayText, LineBreaksAndControlsBecomeSpaces)
{
    EXPECT_EQ(displayText("first\nsecond\r\nthird\tfourth"), "first second  third fourth");
    EXPECT_EQ(displayText(std::string("a\0b", 3)), "a b");
    EXPECT_EQ(displayText("a\x7f" "b"), "a b");
    // C1 controls, and the line and paragraph separators.
    EXPECT_EQ(displayText("a\u0085b\u2028c\u2029d"), "a b c d");
    EXPECT_EQ(displayText("\n\n  padded \n"), "padded");
}

TEST(DisplayText, BidirectionalControlsGo)
{
    // "user" followed by an override that would show "moc.elpmaxe" reversed.
    EXPECT_EQ(displayText("user\u202Emoc.elpmaxe\u202C"), "usermoc.elpmaxe");
    for (const char* control : {"\u202A", "\u202B", "\u202C", "\u202D", "\u202E", "\u2066", "\u2067", "\u2068",
                                "\u2069", "\u200E", "\u200F", "\u061C"})
        EXPECT_EQ(displayText(std::string("a") + control + "b"), "ab") << control;
}

TEST(DisplayText, InvalidUtf8IsReplaced)
{
    EXPECT_EQ(displayText("a\xff" "b"), "a\uFFFDb");
    // An overlong encoding of "/" and a lone surrogate.
    EXPECT_EQ(displayText("\xc0\xaf"), "\uFFFD");
    EXPECT_EQ(displayText("\xed\xa0\x80"), "\uFFFD");
    EXPECT_EQ(displayText("cut\xe2\x9c"), "cut\uFFFD\uFFFD");
}

TEST(DisplayText, LongTextIsCutWithAnEllipsis)
{
    EXPECT_EQ(displayText(std::string(kDisplayTextLength, 'x')), std::string(kDisplayTextLength, 'x'));
    const std::string cut = displayText(std::string(10000, 'x'));
    EXPECT_EQ(cut, std::string(kDisplayTextLength - 1, 'x') + "\u2026");
    // Counted in characters, never cutting one in half.
    EXPECT_EQ(displayText("ééééé", 3), "éé\u2026");
    EXPECT_EQ(displayText("ab   cdef", 5), "ab\u2026");
}

std::string selfExecutable()
{
    char self[4096];
    const ssize_t length = ::readlink("/proc/self/exe", self, sizeof(self) - 1);
    return length > 0 ? std::string(self, size_t(length)) : std::string();
}

TEST(PeerProcess, NamesTheProcessAtTheOtherEndAndItsParent)
{
    // A child of this process connects: its executable is this one, and
    // its parent this process.
    const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(listener, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string name = "passwords-peer-test-" + std::to_string(::getpid());
    std::memcpy(address.sun_path + 1, name.data(), name.size());
    const socklen_t size = socklen_t(offsetof(sockaddr_un, sun_path) + 1 + name.size());
    ASSERT_EQ(::bind(listener, reinterpret_cast<const sockaddr*>(&address), size), 0);
    ASSERT_EQ(::listen(listener, 1), 0);
    int release[2];
    ASSERT_EQ(::pipe(release), 0);
    const pid_t child = ::fork();
    ASSERT_GE(child, 0);
    if (child == 0) {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&address), size) != 0)
            ::_exit(1);
        char byte;
        ::close(release[1]);
        (void)!::read(release[0], &byte, 1);
        ::_exit(0);
    }
    ::close(release[0]);
    const int connection = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
    ASSERT_GE(connection, 0);
    const PeerProcess peer = peerOfSocket(connection);
    ::close(release[1]);
    int status = 0;
    ::waitpid(child, &status, 0);
    ::close(connection);
    ::close(listener);

    EXPECT_EQ(peer.userId, ::geteuid());
    EXPECT_EQ(peer.processId, uint32_t(child));
    EXPECT_EQ(peer.executable, selfExecutable());
    EXPECT_EQ(peer.parentName, fileName(selfExecutable()));

    // Not a socket: nothing.
    const PeerProcess none = peerOfSocket(-1);
    EXPECT_EQ(none.processId, 0u);
    EXPECT_TRUE(none.executable.empty());

    EXPECT_EQ(fileName("/usr/lib/relay"), "relay");
    EXPECT_EQ(fileName("relay"), "relay");
}
