#pragma once
#include <string>

std::string run_command(const std::string& cmd);
std::optional<std::string> read_file(const std::string& path);
bool save_file(const std::string& filename, const std::string& content);
std::optional<std::string> encrypt(const std::string& data);
