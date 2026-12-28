#include "utils.h"
#include "config.h"
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <cstring>
#include <iostream>
#include <sodium.h>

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

std::optional<std::string> encrypt(const std::string& data) {
    if (sodium_init() < 0) {
        return std::nullopt;
    }

    unsigned char key[crypto_secretbox_KEYBYTES];

    std::ifstream key_file(".key", std::ios::binary);
    if (!key_file.read(reinterpret_cast<char*>(key), sizeof(key))) {
        return std::nullopt;
    }

    std::string encrypted(crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES + data.size(), '\0');

    auto* nonce = reinterpret_cast<unsigned char*>(encrypted.data());

    randombytes_buf(nonce, crypto_secretbox_NONCEBYTES);

    crypto_secretbox_easy(
        nonce + crypto_secretbox_NONCEBYTES,
        reinterpret_cast<const unsigned char*>(data.data()),
        data.size(),
        nonce,
        key
    );

    sodium_memzero(key, sizeof(key));

    return encrypted;
}
