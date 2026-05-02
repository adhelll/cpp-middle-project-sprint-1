#include "cmd_options.h"
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>

namespace fs = std::filesystem;
using namespace CryptoGuard;

class TempFileFixture : public ::testing::Test {
protected:
    void SetUp() override {
        testDir_ = fs::temp_directory_path() / "cmd_options_test";
        fs::create_directories(testDir_);

        inputFile_ = testDir_ / "input.txt";
        if (!std::filesystem::exists(inputFile_)) {
            std::ofstream file(inputFile_.string());
        }

        outputFile_ = testDir_ / "output.txt";

        inputFileStr_ = inputFile_.string();
        outputFileStr_ = outputFile_.string();
    }

    void TearDown() override { fs::remove_all(testDir_); }

    fs::path testDir_;
    fs::path inputFile_;
    fs::path outputFile_;

    std::string flagInput_ = "--input";
    std::string flagOutput_ = "--output";
    std::string flagPassword_ = "--password";
    std::string flagCommand_ = "--command";
    std::string flagHelp_ = "--help";

    std::string programName_ = "cmd_options_test";

    std::string cmdEncrypt_ = "encrypt";
    std::string cmdDecrypt_ = "decrypt";
    std::string cmdChecksum = "checksum";

    std::string inputFileStr_;
    std::string outputFileStr_;
};

TEST(ProgramOptionsTest, ConstructorCreatesDefaultDescription) {
    ProgramOptions options;
    SUCCEED();
}

TEST_F(TempFileFixture, ParseValidCommandEncrypt) {
    ProgramOptions options;

    std::string password{"12345"};
    ProgramOptions::COMMAND_TYPE cmd = ProgramOptions::COMMAND_TYPE::ENCRYPT;

    char *argv[] = {programName_.data(), flagInput_.data(),     inputFileStr_.data(),
                    flagOutput_.data(),  outputFileStr_.data(), flagPassword_.data(),
                    password.data(),     flagCommand_.data(),   cmdEncrypt_.data()};

    int argc = sizeof(argv) / sizeof(argv[0]);

    EXPECT_NO_THROW(options.Parse(argc, argv));

    EXPECT_EQ(options.GetCommand(), cmd);
    EXPECT_EQ(options.GetPassword(), password);
    EXPECT_EQ(options.GetInputFile(), inputFile_.string());
    EXPECT_EQ(options.GetOutputFile(), outputFile_.string());
}

TEST_F(TempFileFixture, ParseValidCommandDecrypt) {
    ProgramOptions options;

    std::string password{"12345"};
    ProgramOptions::COMMAND_TYPE cmd = ProgramOptions::COMMAND_TYPE::DECRYPT;

    char *argv[] = {programName_.data(), flagInput_.data(),     inputFileStr_.data(),
                    flagOutput_.data(),  outputFileStr_.data(), flagPassword_.data(),
                    password.data(),     flagCommand_.data(),   cmdDecrypt_.data()};

    int argc = sizeof(argv) / sizeof(argv[0]);

    EXPECT_NO_THROW(options.Parse(argc, argv));

    EXPECT_EQ(options.GetCommand(), cmd);
    EXPECT_EQ(options.GetPassword(), password);
    EXPECT_EQ(options.GetInputFile(), inputFile_.string());
    EXPECT_EQ(options.GetOutputFile(), outputFile_.string());
}

TEST_F(TempFileFixture, ParseValidCommandChecksum) {
    ProgramOptions options;

    std::string password{"12345"};
    ProgramOptions::COMMAND_TYPE cmd = ProgramOptions::COMMAND_TYPE::CHECKSUM;

    char *argv[] = {programName_.data(), flagInput_.data(),     inputFileStr_.data(),
                    flagOutput_.data(),  outputFileStr_.data(), flagPassword_.data(),
                    password.data(),     flagCommand_.data(),   cmdChecksum.data()};

    int argc = sizeof(argv) / sizeof(argv[0]);

    EXPECT_NO_THROW(options.Parse(argc, argv));

    EXPECT_EQ(options.GetCommand(), cmd);
    EXPECT_EQ(options.GetPassword(), password);
    EXPECT_EQ(options.GetInputFile(), inputFile_.string());
    EXPECT_EQ(options.GetOutputFile(), outputFile_.string());
}

TEST_F(TempFileFixture, NoInputFile) {
    ProgramOptions options;

    std::string password{"12345"};
    ProgramOptions::COMMAND_TYPE cmd = ProgramOptions::COMMAND_TYPE::ENCRYPT;

    char *argv[] = {programName_.data(), flagOutput_.data(),  outputFileStr_.data(), flagPassword_.data(),
                    password.data(),     flagCommand_.data(), cmdEncrypt_.data()};

    int argc = sizeof(argv) / sizeof(argv[0]);

    EXPECT_ANY_THROW(options.Parse(argc, argv));
}

TEST_F(TempFileFixture, ParseNoCommand) {
    ProgramOptions options;

    std::string password{"12345"};

    char *argv[] = {programName_.data(),   flagInput_.data(),    inputFileStr_.data(), flagOutput_.data(),
                    outputFileStr_.data(), flagPassword_.data(), password.data()};

    int argc = sizeof(argv) / sizeof(argv[0]);

    EXPECT_ANY_THROW(options.Parse(argc, argv));
}

TEST_F(TempFileFixture, ParseNoPassword) {
    ProgramOptions options;

    char *argv[] = {programName_.data(),   flagInput_.data(),   inputFileStr_.data(), flagOutput_.data(),
                    outputFileStr_.data(), flagCommand_.data(), cmdChecksum.data()};

    int argc = sizeof(argv) / sizeof(argv[0]);

    EXPECT_NO_THROW(options.Parse(argc, argv));
    EXPECT_EQ(options.GetPassword(), "1p2a3s4s");
}

TEST_F(TempFileFixture, ParseHelp) {
    ProgramOptions options;

    char *argv[] = {programName_.data(), flagHelp_.data()};

    int argc = sizeof(argv) / sizeof(argv[0]);

    EXPECT_NO_THROW(options.Parse(argc, argv));
    EXPECT_EQ(options.GetState(), ProgramOptions::STATE::HELP_REQUEST);
    std::stringstream help_output;

    options.GetHelp(help_output);
    std::string help_text = help_output.str();

    EXPECT_NE(help_text.find("--help"), std::string::npos);
    EXPECT_NE(help_text.find("--input"), std::string::npos);
    EXPECT_NE(help_text.find("--output"), std::string::npos);
    EXPECT_NE(help_text.find("--password"), std::string::npos);
    EXPECT_NE(help_text.find("--command"), std::string::npos);
}

TEST_F(TempFileFixture, ParseNotValidInput) {
    ProgramOptions options;

    std::string password{"12345"};
    ProgramOptions::COMMAND_TYPE cmd = ProgramOptions::COMMAND_TYPE::ENCRYPT;

    std::string invalid{"Invalid.txt"};

    char *argv[] = {programName_.data(), flagInput_.data(),     invalid.data(),
                    flagOutput_.data(),  outputFileStr_.data(), flagPassword_.data(),
                    password.data(),     flagCommand_.data(),   cmdEncrypt_.data()};

    int argc = sizeof(argv) / sizeof(argv[0]);

    EXPECT_ANY_THROW(options.Parse(argc, argv));
}
