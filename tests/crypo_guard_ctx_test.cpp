#include "crypto_guard_ctx.h"
#include <gtest/gtest.h>
#include <print>
#include <sstream>
#include <stdexcept>
#include <string_view>

TEST(CryptoGuardTests, EncryptSuccessCheck) {
    std::stringstream inStream("test string");
    std::stringstream outStream;
    CryptoGuard::CryptoGuardCtx ctx;
    ASSERT_NO_THROW(ctx.EncryptFile(inStream, outStream, "12345678"));
    ASSERT_NE(inStream.str(), outStream.str());
}

TEST(CryptoGuardTests, EncryptFailedStreamCheck) {
    std::stringstream inStream;
    inStream.setstate(std::ios::failbit);
    std::stringstream outStream;
    CryptoGuard::CryptoGuardCtx ctx;
    ASSERT_THROW(ctx.EncryptFile(inStream, outStream, "12345678"), std::runtime_error);
}

TEST(CryptoGuardTests, EncryptEmptyStringCheck) {
    std::stringstream inStream("");
    std::stringstream outStream;
    CryptoGuard::CryptoGuardCtx ctx;
    ASSERT_NO_THROW(ctx.EncryptFile(inStream, outStream, "12345678"));
    ASSERT_NE(inStream.str(), outStream.str());
}

TEST(CryptoGuardTests, EqualPasswordCheck) {
    std::stringstream inStream("test string");
    std::stringstream firstPasswordStream;
    std::stringstream secondPasswordStream;
    std::string_view password("1234567890");
    CryptoGuard::CryptoGuardCtx ctx;
    ASSERT_NO_THROW(ctx.EncryptFile(inStream, firstPasswordStream, password));
    ASSERT_NE(inStream.str(), firstPasswordStream.str());

    inStream.clear();
    inStream.seekg(0, std::ios::beg);
    ASSERT_NO_THROW(ctx.EncryptFile(inStream, secondPasswordStream, password));
    ASSERT_NE(inStream.str(), secondPasswordStream.str());

    ASSERT_EQ(firstPasswordStream.str(), secondPasswordStream.str());
}

TEST(CryptoGuardTests, DifferentPasswordCheck) {
    std::stringstream inStream("test string");
    std::stringstream firstPasswordStream;
    std::stringstream secondPasswordStream;
    CryptoGuard::CryptoGuardCtx ctx;
    ASSERT_NO_THROW(ctx.EncryptFile(inStream, firstPasswordStream, "12345678"));
    ASSERT_NE(inStream.str(), firstPasswordStream.str());

    inStream.clear();
    inStream.seekg(0, std::ios::beg);
    ASSERT_NO_THROW(ctx.EncryptFile(inStream, secondPasswordStream, "abcdefjh"));
    ASSERT_NE(inStream.str(), secondPasswordStream.str());

    ASSERT_NE(firstPasswordStream.str(), secondPasswordStream.str());
}

TEST(CryptoGuardTests, DecryptSuccessCheck) {
    std::stringstream inStream("test string");
    std::stringstream outStream;
    std::string_view password("1234567890");
    CryptoGuard::CryptoGuardCtx ctx;
    ASSERT_NO_THROW(ctx.EncryptFile(inStream, outStream, password));

    std::stringstream decryptStream;
    ASSERT_NO_THROW(ctx.DecryptFile(outStream, decryptStream, password));
    ASSERT_EQ(inStream.str(), decryptStream.str());
}

TEST(CryptoGuardTests, DecryptFailedStreamCheck) {
    std::stringstream inStream("some crypted string");
    std::stringstream outStream;
    std::string_view password("1234567890");
    CryptoGuard::CryptoGuardCtx ctx;

    outStream.setstate(std::ios::failbit);
    ASSERT_THROW(ctx.DecryptFile(inStream, outStream, password), std::runtime_error);
}

TEST(CryptoGuardTests, DecryptDifferentPasswordCheck) {
    std::stringstream inStream("test string");
    std::stringstream outStream;
    std::string_view encryptPassword("12345678");
    std::string_view decryptPassword("abcdefjh");
    CryptoGuard::CryptoGuardCtx ctx;
    ASSERT_NO_THROW(ctx.EncryptFile(inStream, outStream, encryptPassword));

    std::stringstream decryptStream;
    ASSERT_THROW(ctx.DecryptFile(outStream, decryptStream, decryptPassword), std::runtime_error);
}

TEST(CryptoGuardTests, DecryptEmptyStringCheck) {
    std::stringstream inStream("");
    std::stringstream outStream;
    std::string_view password("1234567890");
    CryptoGuard::CryptoGuardCtx ctx;
    ASSERT_NO_THROW(ctx.EncryptFile(inStream, outStream, password));

    std::stringstream decryptStream;
    ASSERT_NO_THROW(ctx.DecryptFile(outStream, decryptStream, password));
    ASSERT_EQ(inStream.str(), decryptStream.str());
}

TEST(CryptoGuardTests, CalculateChecksumSuccessCheck) {
    const std::string etalon("d5579c46dfcc7f18207013e65b44e4cb4e2c2298f4ac457ba8f82743f31e930b");
    std::stringstream inStream("test string");
    CryptoGuard::CryptoGuardCtx ctx;
    ASSERT_EQ(ctx.CalculateChecksum(inStream), etalon);
}
