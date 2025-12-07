
#include "crypto_guard_ctx.h"

#include <array>
#include <memory>
#include <openssl/evp.h>
#include <print>
#include <stdexcept>
#include <vector>

using CipherCtxUniquePtr =
    std::unique_ptr<EVP_CIPHER_CTX, decltype([](EVP_CIPHER_CTX *ctx) { EVP_CIPHER_CTX_free(ctx); })>;

namespace {

struct AesCipherParams {
    static const size_t KEY_SIZE = 32;             // AES-256 key size
    static const size_t IV_SIZE = 16;              // AES block size (IV length)
    const EVP_CIPHER *cipher = EVP_aes_256_cbc();  // Cipher algorithm

    int encrypt;                              // 1 for encryption, 0 for decryption
    std::array<unsigned char, KEY_SIZE> key;  // Encryption key
    std::array<unsigned char, IV_SIZE> iv;    // Initialization vector
};

}  // namespace

namespace CryptoGuard {

class CryptoGuardCtx::Impl {
public:
    Impl() { OpenSSL_add_all_algorithms(); }

    ~Impl() { EVP_cleanup(); }

    Impl(const Impl &) = delete;
    Impl &operator=(const Impl &) = delete;

    Impl(Impl &&) noexcept = default;
    Impl &operator=(Impl &&) noexcept = default;

    void EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
        if (!inStream || !outStream) {
            throw std::runtime_error("got invalid stream");
        }
        auto params = CreateChiperParamsFromPassword(password);
        params.encrypt = 1;
        DoCrypt(params, inStream, outStream);
    }

    void DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
        if (!inStream || !outStream) {
            throw std::runtime_error("got invalid stream");
        }
        auto params = CreateChiperParamsFromPassword(password);
        params.encrypt = 0;
        DoCrypt(params, inStream, outStream);
    }

    std::string CalculateChecksum(std::iostream &inStream) { return "NOT_IMPLEMENTED"; }

    AesCipherParams CreateChiperParamsFromPassword(std::string_view password) {
        AesCipherParams params;
        constexpr std::array<unsigned char, 8> salt = {'1', '2', '3', '4', '5', '6', '7', '8'};

        int result = EVP_BytesToKey(params.cipher, EVP_sha256(), salt.data(),
                                    reinterpret_cast<const unsigned char *>(password.data()), password.size(), 1,
                                    params.key.data(), params.iv.data());

        if (result == 0) {
            throw std::runtime_error{"Failed to create a key from password"};
        }

        return params;
    }

private:
    void DoCrypt(const AesCipherParams &params, std::iostream &inStream, std::iostream &outStream) {
        CipherCtxUniquePtr ctx(EVP_CIPHER_CTX_new());
        if (!ctx) {
            throw std::runtime_error("failed to create cipher context");
        }

        if (!EVP_CipherInit_ex(ctx.get(), params.cipher, nullptr, params.key.data(), params.iv.data(),
                               params.encrypt)) {
            throw std::runtime_error("failed to init ctx");
        }

        const size_t bufferSize = 4096;
        std::vector<unsigned char> outBuf(bufferSize + EVP_MAX_BLOCK_LENGTH);
        std::vector<unsigned char> inBuf(bufferSize);
        int outLen;
        size_t bytesRead = 0;

        while (inStream) {
            inStream.read(reinterpret_cast<char *>(inBuf.data()), inBuf.size());
            bytesRead = inStream.gcount();
            if (bytesRead > 0) {
                if (!EVP_CipherUpdate(ctx.get(), outBuf.data(), &outLen, inBuf.data(), bytesRead)) {
                    throw std::runtime_error("failed to update ctx");
                }

                outStream.write(reinterpret_cast<const char *>(outBuf.data()), outLen);
                if (!outStream) {
                    throw std::runtime_error("failed to write to output stream");
                }
            }

            if (inStream.eof()) {
                break;
            } else if (inStream.fail()) {
                throw std::runtime_error("failed to read from stream");
            }
        }

        if (!EVP_CipherFinal_ex(ctx.get(), outBuf.data(), &outLen)) {
            throw std::runtime_error("failed to finalize encryption");
        }
        if (outLen > 0) {
            outStream.write(reinterpret_cast<const char *>(outBuf.data()), outLen);
            if (!outStream) {
                throw std::runtime_error("failed to write to output stream");
            }
        }
        outStream.flush();
    }
};

CryptoGuardCtx::CryptoGuardCtx() : pImpl_(std::make_unique<Impl>()) {}

CryptoGuardCtx::~CryptoGuardCtx() {}

void CryptoGuardCtx::EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    pImpl_->EncryptFile(inStream, outStream, password);
}

void CryptoGuardCtx::DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    pImpl_->DecryptFile(inStream, outStream, password);
}

std::string CryptoGuardCtx::CalculateChecksum(std::iostream &inStream) { return pImpl_->CalculateChecksum(inStream); }

}  // namespace CryptoGuard
