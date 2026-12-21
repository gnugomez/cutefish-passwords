// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "common/scratch_dir.h"

#include "shell/trash.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <sstream>

using namespace passwords;
using passwords::test::ScratchDir;

namespace {

std::string contents(const std::string& path)
{
    std::ifstream file(path);
    std::stringstream text;
    text << file.rdbuf();
    return text.str();
}

} // namespace

TEST(Trash, MovesTheFileAndRecordsWhereItWas)
{
    ScratchDir scratch;
    const std::string folder = scratch.file("My Exports");
    std::filesystem::create_directory(folder);
    const std::string file = folder + "/Passwords.csv";
    std::ofstream(file) << "Title,Password\n";
    const std::string trash = scratch.file("Trash");
    ASSERT_TRUE(shell::moveToTrash(file, trash, 1'700'000'000));
    EXPECT_FALSE(std::filesystem::exists(file));
    EXPECT_EQ(contents(trash + "/files/Passwords.csv"), "Title,Password\n");
    const std::string info = contents(trash + "/info/Passwords.csv.trashinfo");
    EXPECT_EQ(info.rfind("[Trash Info]\nPath=", 0), 0u);
    // The space is escaped.
    EXPECT_NE(info.find("/My%20Exports/Passwords.csv\n"), std::string::npos);
    EXPECT_NE(info.find("\nDeletionDate="), std::string::npos);
    EXPECT_EQ((std::filesystem::status(trash).permissions() & std::filesystem::perms::all),
              std::filesystem::perms::owner_all);

    // A second file of that name takes another.
    std::ofstream(file) << "again\n";
    ASSERT_TRUE(shell::moveToTrash(file, trash, 1'700'000'100));
    EXPECT_EQ(contents(trash + "/files/Passwords 2.csv"), "again\n");
    EXPECT_TRUE(std::filesystem::exists(trash + "/info/Passwords 2.csv.trashinfo"));
}

TEST(Trash, LeavesWhatItCantMove)
{
    ScratchDir scratch;
    EXPECT_FALSE(shell::moveToTrash(scratch.file("missing.csv"), scratch.file("Trash"), 1));
    const std::string file = scratch.file("kept.csv");
    std::ofstream(file) << "x";
    EXPECT_FALSE(shell::moveToTrash(file, std::string(), 1));
    // A trash that can't be made.
    std::ofstream(scratch.file("not-a-folder")) << "x";
    EXPECT_FALSE(shell::moveToTrash(file, scratch.file("not-a-folder"), 1));
    EXPECT_TRUE(std::filesystem::exists(file));
    EXPECT_FALSE(std::filesystem::exists(scratch.file("Trash")));
}

TEST(Trash, ALinkIsNeitherTrashedNorDeleted)
{
    ScratchDir scratch;
    const std::string file = scratch.file("Passwords.csv");
    std::ofstream(file) << "Title,Password\n";
    const std::string link = scratch.file("export.csv");
    std::filesystem::create_symlink(file, link);
    const std::string trash = scratch.file("Trash");
    // Moving the link's name would leave the file it leads to in place.
    EXPECT_FALSE(shell::moveToTrash(link, trash, 1));
    EXPECT_FALSE(shell::deleteFile(link));
    EXPECT_TRUE(std::filesystem::exists(file));
    EXPECT_TRUE(std::filesystem::is_symlink(link));
    EXPECT_FALSE(std::filesystem::exists(trash + "/files/export.csv"));
}

TEST(Trash, AFileWithAnotherHardLinkIsLeft)
{
    ScratchDir scratch;
    const std::string file = scratch.file("Passwords.csv");
    std::ofstream(file) << "Title,Password\n";
    std::filesystem::create_hard_link(file, scratch.file("copy.csv"));
    EXPECT_FALSE(shell::moveToTrash(file, scratch.file("Trash"), 1));
    EXPECT_FALSE(shell::deleteFile(file));
    EXPECT_TRUE(std::filesystem::exists(file));
}

TEST(Trash, DeletesAPlainFile)
{
    ScratchDir scratch;
    const std::string file = scratch.file("Passwords.csv");
    std::ofstream(file) << "x";
    EXPECT_TRUE(shell::deleteFile(file));
    EXPECT_FALSE(std::filesystem::exists(file));
    EXPECT_FALSE(shell::deleteFile(file));
}
