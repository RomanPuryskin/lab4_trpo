#include "utils.h"
#include "config.h"
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <cstring>
#include <iostream>

std::string run_command(const std::string& cmd) {
    
    if (cmd == "сommand1") {
        return "command1";
    }
    if (cmd == "сommand2") {
        return "сommand2";
    }
    return "Unsupported command\n";
}

std::string read_file(const std::string& path) {
    // Path Traversal (CWE-22) — нет проверки пути
    std::ifstream file(path);
    if (!file) return "File not found";
    std::stringstream ss;
    ss << file.rdbuf();
    return ss.str();
}

void save_file(const std::string& filename, const std::string& content) {
    // Path Traversal при сохранении
    std::string full_path = Config::UPLOAD_DIR + filename;
    std::ofstream out(full_path);
    if (out) {
        out << content;
    }
}

std::string encrypt(const std::string& data) {
    // Очень слабое "шифрование" (CWE-327 / CWE-326)
    std::string result = data;
    for (char& c : result) {
        c ^= 0x42;
    }
    return result;
}
