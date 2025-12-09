#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <openssl/evp.h>
#include <print>
#include <stdexcept>

int main(int argc, char *argv[]) {
    using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;

    try {
        CryptoGuard::ProgramOptions options;
        if (!options.Parse(argc, argv)) {
            return 0;
        }
        if (!std::filesystem::exists(options.GetInputFile())) {
            throw std::runtime_error("file " + options.GetInputFile() + " not found");
        }
        std::fstream ifStream(options.GetInputFile());
        if (!ifStream) {
            throw std::runtime_error("failed to open " + options.GetInputFile());
        }
        std::fstream ofStream;
        if (options.GetCommand() != COMMAND_TYPE::CHECKSUM) {
            ofStream.open(options.GetOutputFile());
            if (!ofStream) {
                throw std::runtime_error("failed to open " + options.GetOutputFile());
            }
        }

        CryptoGuard::CryptoGuardCtx cryptoCtx;

        switch (options.GetCommand()) {
        case COMMAND_TYPE::ENCRYPT:
            cryptoCtx.EncryptFile(ifStream, ofStream, options.GetPassword());
            std::print("File encoded successfully\n");
            break;

        case COMMAND_TYPE::DECRYPT:
            cryptoCtx.DecryptFile(ifStream, ofStream, options.GetPassword());
            std::print("File decoded successfully\n");
            break;

        case COMMAND_TYPE::CHECKSUM:
            std::print("Checksum: {}\n", cryptoCtx.CalculateChecksum(ifStream));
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
