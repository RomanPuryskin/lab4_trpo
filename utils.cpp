#include "utils.h"
#include "config.h"
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <cstring>
#include <iostream>

namespace fs = std::filesystem;

std::string run_command(const std::string& cmd) {
    
    if (cmd == "сommand1") {
        return "command1\n";
    }
    if (cmd == "сommand2") {
        return "сommand2\n";
    }
    return "Unsupported command\n";
}

std::optional<fs::path> check_file_path(const std::string& filename) {
    try {
        const fs::path upload_root = fs::canonical(Config::UPLOAD_DIR);
        const fs::path file_path = fs::weakly_canonical(upload_root / filename);

        if (file_path.parent_path() != upload_root) {
            return std::nullopt;
        }

        return file_path;
    }
    catch (const fs::filesystem_error&) {
        return std::nullopt;
    }
}

std::optional<std::string> read_file(const std::string& path) {
    auto safe_path = check_file_path(path);

    if (!safe_path) {
        return std::nullopt;
    }

    std::ifstream file(*safe_path);
    if (!file) {
        return std::nullopt;
    }

    std::stringstream buffer;
    buffer << file.rdbuf();

    return buffer.str();
}

bool save_file(const std::string& filename, const std::string& content) {
    auto safe_path = check_file_path(filename);

    if (!safe_path) {
        return false;
    }

    std::ofstream out(*safe_path);
    if (!out) {
        return false;
    }

    out << content;
    return out.good();
}

std::string encrypt(const std::string& data) {
    // Очень слабое "шифрование" (CWE-327 / CWE-326)
    std::string result = data;
    for (char& c : result) {
        c ^= 0x42;
    }
    return result;
}
