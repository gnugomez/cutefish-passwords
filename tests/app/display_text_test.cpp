// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/display_text.h"
#include "app/process_descriptor.h"

#include <gtest/gtest.h>

#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace passwords::app;

TEST(DisplayText, PlainTextIsKept)
{
    EXPECT_EQ(displayText("alice@example.com"), "alice@example.com");
    EXPECT_EQ(displayText("Zoë – Ünïcode ✓"), "Zoë – Ünïcode ✓");
    EXPECT_EQ(displayText("caf\u00e9 \U0001F511"), "caf\u00e9 \U0001F511");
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
    EXPECT_EQ(displayText("bad\xff\xc3" "byte"), "bad\uFFFD\uFFFDbyte");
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
    EXPECT_EQ(displayText("abcde", 5), "abcde");
    EXPECT_EQ(displayText("abcdefghij", 5), "abcd\u2026");
    // Counted in characters, never cutting one in half.
    EXPECT_EQ(displayText("ééééé", 3), "éé\u2026");
    EXPECT_EQ(displayText("ab   cdef", 5), "ab\u2026");
    EXPECT_EQ(displayText(std::string(1000, 'x'), 0), std::string(1000, 'x'));
}

TEST(ProcessDescriptor, NamesItsProcessUntilItExits)
{
#ifdef SYS_pidfd_open
    const int self = int(::syscall(SYS_pidfd_open, ::getpid(), 0));
    ASSERT_GE(self, 0);
    EXPECT_EQ(pidOfDescriptor(self), long(::getpid()));
    ::close(self);

    const pid_t child = ::fork();
    ASSERT_GE(child, 0);
    if (child == 0)
        ::_exit(0);
    const int fd = int(::syscall(SYS_pidfd_open, child, 0));
    ASSERT_GE(fd, 0);
    int status = 0;
    ::waitpid(child, &status, 0);
    EXPECT_EQ(pidOfDescriptor(fd), -1);
    ::close(fd);
#endif
    EXPECT_EQ(pidOfDescriptor(-1), std::nullopt);
}
