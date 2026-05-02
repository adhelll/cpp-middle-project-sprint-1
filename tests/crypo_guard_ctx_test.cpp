#include "crypto_guard_ctx.h"
#include <cstddef>
#include <gtest/gtest.h>
#include <random>
#include <string>

using namespace CryptoGuard;

class CryptoGuardTestFixture : public ::testing::Test {
protected:
    void SetUp() override {}

    int GetRandomInt() {
        static constexpr size_t MIN_RANDOM_SIZE = 16;
        static constexpr size_t MAX_RANDOM_SIZE = 1024;
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<> dis(MIN_RANDOM_SIZE, MAX_RANDOM_SIZE);
        return dis(gen);
    }

    std::string GenerateRandomText() {
        const std::string chars = "abcdefghijklmnopqrstuvwxyz"
                                  "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                  "0123456789"
                                  "!@#$%^&*()_+-=[]{}|;:,.<>?";

        auto size = GetRandomInt();

        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<> dis(0, chars.size() - 1);

        std::string result;
        result.reserve(size);
        for (size_t i = 0; i < size; ++i) {
            result += chars[dis(gen)];
        }
        return result;
    }

    void TearDown() override {}
};

TEST(TestCryptoGuard, SimpleCheck) { EXPECT_EQ(1 + 1, 2); }

TEST_F(CryptoGuardTestFixture, EncryptEmptyInputFile) {
    CryptoGuardCtx ctx;

    std::stringstream input{""};
    std::stringstream output{""};

    EXPECT_NO_THROW(ctx.EncryptFile(input, output, "empty"));
    EXPECT_TRUE(output.str().size() > 0);
}

TEST_F(CryptoGuardTestFixture, EncryptEmptyPassword) {
    CryptoGuardCtx ctx;

    std::stringstream input{""};
    std::stringstream output{""};

    EXPECT_ANY_THROW(ctx.EncryptFile(input, output, ""));
}

TEST_F(CryptoGuardTestFixture, EncryptBadInputFile) {
    CryptoGuardCtx ctx;

    std::stringstream input;
    std::stringstream output;

    input.setstate(std::ios::failbit);

    EXPECT_ANY_THROW(ctx.EncryptFile(input, output, "empty"));
}

TEST_F(CryptoGuardTestFixture, EncryptBadOutputFile) {
    CryptoGuardCtx ctx;

    std::stringstream input;
    std::stringstream output;

    output.setstate(std::ios::failbit);

    EXPECT_ANY_THROW(ctx.EncryptFile(input, output, "empty"));
}

TEST_F(CryptoGuardTestFixture, DecryptEmptyInputFile) {
    CryptoGuardCtx ctx;

    std::stringstream input{""};
    std::stringstream output{""};

    EXPECT_ANY_THROW(ctx.DecryptFile(input, output, "empty"));
}

TEST_F(CryptoGuardTestFixture, DecryptEmptyPassword) {
    CryptoGuardCtx ctx;

    std::stringstream input{""};
    std::stringstream output{""};

    EXPECT_ANY_THROW(ctx.DecryptFile(input, output, ""));
}

TEST_F(CryptoGuardTestFixture, DecryptBadInputFile) {
    CryptoGuardCtx ctx;

    std::stringstream input;
    std::stringstream output;

    input.setstate(std::ios::failbit);

    EXPECT_ANY_THROW(ctx.DecryptFile(input, output, "empty"));
}

TEST_F(CryptoGuardTestFixture, DecryptBadOutputFile) {
    CryptoGuardCtx ctx;

    std::stringstream input;
    std::stringstream output;

    output.setstate(std::ios::failbit);

    EXPECT_ANY_THROW(ctx.DecryptFile(input, output, "empty"));
}

TEST_F(CryptoGuardTestFixture, EncryptDecrypt) {
    static constexpr size_t TEST_COUNT = 512;
    CryptoGuardCtx ctx;

    for (size_t i = 0; i < TEST_COUNT; i++) {
        auto password = GenerateRandomText();
        auto text = GenerateRandomText();

        std::stringstream original;
        std::stringstream encrypted;
        std::stringstream dencrypted;

        original.write(text.data(), text.size());

        EXPECT_NO_THROW(ctx.EncryptFile(original, encrypted, password));
        EXPECT_TRUE(encrypted.str().size() > 0);
        EXPECT_NO_THROW(ctx.DecryptFile(encrypted, dencrypted, password));

        EXPECT_EQ(original.str(), dencrypted.str());
    }
}

TEST_F(CryptoGuardTestFixture, CalculateChecksumBadInputFile) {
    CryptoGuardCtx ctx;

    std::stringstream input;

    input.setstate(std::ios::failbit);

    EXPECT_ANY_THROW(ctx.CalculateChecksum(input));
}

TEST_F(CryptoGuardTestFixture, CalculateChecksumKnownValue) {
    CryptoGuardCtx ctx;

    struct TestCase {
        std::string input;
        std::string expectedHash;
    };

    std::vector<TestCase> tests = {
        {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
        {"Hello, World!", "dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f"},
        {"Test data for checksum calculation", "3608756127feb68ee55aa9303fd5e72ea60d80299305edefbf45f0386eccfd3b"}};

    for (const auto &test : tests) {
        std::stringstream input(test.input);
        auto hash = ctx.CalculateChecksum(input);

        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (size_t i = 0; i < hash.size(); ++i) {
            oss << std::setw(2) << static_cast<int>(static_cast<unsigned char>(hash[i]));
        }

        EXPECT_EQ(test.expectedHash, oss.str());
    }
}