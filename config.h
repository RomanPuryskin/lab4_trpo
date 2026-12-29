
#pragma once
#include <string>
#include <fstream>
#include <cstdlib>

namespace Config {
    inline std::string SECRET_KEY;
    inline std::string ADMIN_PASSWORD;

    const std::string DB_FILE = "users.db";
    const std::string UPLOAD_DIR = "uploads/";
    const int PORT = 8080;
    const bool DEBUG = true;

    inline bool load() {
        std::ifstream env_file(".env");

        if (!env_file.is_open()) {
            return false;
        }

        std::string line;

        while (std::getline(env_file, line)) {
            auto separator = line.find('=');

            if (separator == std::string::npos) {
                continue;
            }

            std::string key = line.substr(0, separator);
            std::string value = line.substr(separator + 1);

            if (key == "SECRET_KEY") {
                SECRET_KEY = value;
            }
            else if (key == "ADMIN_PASSWORD") {
                ADMIN_PASSWORD = value;
            }
        }

        return !SECRET_KEY.empty() && !ADMIN_PASSWORD.empty();
    }
}
