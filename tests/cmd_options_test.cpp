#include "cmd_options.h"
#include <gtest/gtest.h>

TEST(TestProgramOptions, FullOptionCheck) {
    const char *argv[] = {"program_name", "--command",  "encrypt",    "--input", "test.txt",
                          "--output",     "output.txt", "--password", "12345678"};
    CryptoGuard::ProgramOptions options;
    EXPECT_TRUE(options.Parse(sizeof(argv) / sizeof(*argv), argv));
}

TEST(TestProgramOptions, FullChecksumOptionCheck) {
    const char *argv[] = {"program_name", "--command", "checksum", "--input", "test.txt"};
    CryptoGuard::ProgramOptions options;
    EXPECT_TRUE(options.Parse(sizeof(argv) / sizeof(*argv), argv));
}

TEST(TestProgramOptions, WithoutOptionCheck) {
    const char *argv[] = {"program_name", ""};
    CryptoGuard::ProgramOptions options;
    EXPECT_FALSE(options.Parse(sizeof(argv) / sizeof(*argv), argv));
}

TEST(TestProgramOptions, ExtraOptionCheck) {
    const char *argv[] = {"program_name", "--command",  "encrypt",  "--input",      "test.txt",           "--output",
                          "output.txt",   "--password", "12345678", "--new_option", "new_option_argument"};
    CryptoGuard::ProgramOptions options;
    EXPECT_FALSE(options.Parse(sizeof(argv) / sizeof(*argv), argv));
}

TEST(TestProgramOptions, DuplicateOptionCheck) {
    const char *argv[] = {"program_name", "--command",  "encrypt",  "--input",   "test.txt", "--output",
                          "output.txt",   "--password", "12345678", "--command", "decrypt"};
    CryptoGuard::ProgramOptions options;
    EXPECT_FALSE(options.Parse(sizeof(argv) / sizeof(*argv), argv));
}

TEST(TestProgramOptions, UnknownCommandOptionCheck) {
    const char *argv[] = {"program_name", "--command",  "crypt",      "--input", "test.txt",
                          "--output",     "output.txt", "--password", "12345678"};
    CryptoGuard::ProgramOptions options;
    EXPECT_FALSE(options.Parse(sizeof(argv) / sizeof(*argv), argv));
}

TEST(TestProgramOptions, MissingOptionCheck) {
    const char *argv[] = {"program_name", "--command", "encrypt", "--input", "test.txt", "--output", "12345678"};
    CryptoGuard::ProgramOptions options;
    EXPECT_FALSE(options.Parse(sizeof(argv) / sizeof(*argv), argv));
}
