#include "cmd_options.h"
#include <fstream>

namespace CryptoGuard {

namespace po = boost::program_options;

ProgramOptions::ProgramOptions() : desc_("Allowed options") {
    desc_.add_options()("help,h", "Show help message")(
        "input,i", po::value<std::string>()->required()->notifier([&](const std::string &input) {
            std::fstream f(input);
            if (!f.good()) {
                throw std::runtime_error("Invalid input file " + input);
            }
            inputFile_ = input;
        }),
        "Input file path")("output,o",
                           po::value<std::string>()->default_value("output")->notifier(
                               [&](const std::string &output) { outputFile_ = output; }),
                           "Output file path")(
        "password,p", po::value<std::string>()->default_value("1p2a3s4s")->notifier([&](const std::string &password) {
            password_ = password;
        }),
        "Password")("command,c", po::value<std::string>()->required()->notifier([&](const std::string &command) {
        if (not commandMapping_.contains(command)) {
            throw std::runtime_error("Invalid command");
        }
        command_ = commandMapping_.at(command);
    }),
                    "Command");
}

ProgramOptions::~ProgramOptions() = default;

void ProgramOptions::Parse(int argc, char *argv[]) {
    po::variables_map vm;
    po::store(po::command_line_parser(argc, argv).options(desc_).run(), vm);

    if (vm.count("help")) {
        state_ = STATE::HELP_REQUEST;
        return;
    }

    state_ = STATE::OK;
    po::notify(vm);
}

}  // namespace CryptoGuard
