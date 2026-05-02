#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include <fstream>
#include <iostream>
#include <openssl/evp.h>
#include <print>
#include <stdexcept>

int main(int argc, char *argv[]) {
    try {
        CryptoGuard::ProgramOptions options;
        CryptoGuard::CryptoGuardCtx cryptoCtx;

        options.Parse(argc, argv);

        if (options.GetState() == CryptoGuard::ProgramOptions::STATE::HELP_REQUEST) {
            options.GetHelp(std::cout);
            return 0;
        }

        using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;
        auto command = options.GetCommand();

        const auto &inputPath = options.GetInputFile();
        if (inputPath.empty()) {
            throw std::runtime_error("Input file path is empty");
        }

        std::fstream input(inputPath, std::ios::in | std::ios::binary);
        if (!input.is_open()) {
            throw std::runtime_error("Cannot open input file: " + inputPath);
        }

        if (command == COMMAND_TYPE::CHECKSUM) {
            std::print("Checksum: {}\n", cryptoCtx.CalculateChecksum(input));
            return 0;
        }

        const auto &outputPath = options.GetOutputFile();
        if (outputPath.empty()) {
            throw std::runtime_error("Output file path is empty");
        }

        std::fstream output(outputPath, std::ios::out | std::ios::binary | std::ios::trunc);
        if (!output.is_open()) {
            throw std::runtime_error("Cannot create output file: " + outputPath);
        }

        switch (options.GetCommand()) {
        case COMMAND_TYPE::ENCRYPT:
            cryptoCtx.EncryptFile(input, output, options.GetPassword());
            std::print("File encoded successfully\n");
            break;

        case COMMAND_TYPE::DECRYPT:
            cryptoCtx.DecryptFile(input, output, options.GetPassword());
            std::print("File decoded successfully\n");
            break;

        default:
            throw std::runtime_error{"Unsupported command"};
        }

    } catch (const std::exception &e) {
        std::print(std::cerr, "Error: {}\n", e.what());
        return 1;
    }

    return 0;
}