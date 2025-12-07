#include "cmd_options.h"
#include <boost/program_options/errors.hpp>
#include <boost/program_options/options_description.hpp>
#include <boost/program_options/parsers.hpp>
#include <boost/program_options/value_semantic.hpp>
#include <boost/program_options/variables_map.hpp>
#include <exception>
#include <print>
#include <sstream>

namespace {

void PrintOptions(const boost::program_options::options_description &desc) {
    std::ostringstream oss;
    oss << desc;
    std::print("{}\n", oss.str());
}
}  // namespace

namespace CryptoGuard {

ProgramOptions::ProgramOptions() : desc_("Allowed options") {
    namespace po = boost::program_options;
    // clang-format off
    desc_.add_options()
        ("help,h", "produce this message")
        ("command,c", po::value<std::string>(),"command: encrypt, decrypt, checksum")
        ("input,i", po::value<std::string>(&inputFile_), "input file path")
        ("output,o", po::value<std::string>(&outputFile_), "output file path")
        ("password,p", po::value<std::string>(&password_), "cypher password");
    // clang-format on
}

ProgramOptions::~ProgramOptions() = default;

bool ProgramOptions::Parse(const int argc, const char *const argv[]) {
    namespace po = boost::program_options;

    po::variables_map vm;
    try {
        po::store(po::parse_command_line(argc, argv, desc_), vm);
        po::notify(vm);
        if (vm.count("help")) {
            std::print("found help\n");
            PrintOptions(desc_);
            return false;
        }
        if (!vm.count("command")) {
            std::print("Error: The option --command is requiered but missing\n");
            return false;
        }
        auto it = commandMapping_.find(vm["command"].as<std::string>());
        if (it == commandMapping_.end()) {
            std::print("Error: Unknown command. Must be encrypt, decrypt or checksum\n");
            return false;
        }
        command_ = it->second;
        if (inputFile_.empty()) {
            std::print("Error: The command --{} is required --input option\n", it->first);
            return false;
        }
        if (command_ != COMMAND_TYPE::CHECKSUM && (outputFile_.empty() || password_.empty())) {
            std::print("Error: The command --{} is required --output option\n", it->first);
            return false;
        }
    } catch (const po::error &e) {
        std::print("Error: {}\n", e.what());
        PrintOptions(desc_);
        return false;
    } catch (const std::exception &e) {
        std::print("Error: {}\n", e.what());
        return false;
    }
    return true;
}

}  // namespace CryptoGuard
