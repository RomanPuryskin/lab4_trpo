#include "httplib.h"
#include "config.h"
#include "auth.h"
#include "documents.h"
#include "utils.h"
#include <iostream>
#include <map>
#include <string>
#include <filesystem>

namespace fs = std::filesystem;

std::map<std::string, User> sessions;   // session_id → user

int main() {

    if (!Config::load()) {
        std::cerr << "Failed to load environment variables" << std::endl;
        return 1;
    }

    // Создаём папку для загрузок
    fs::create_directories(Config::UPLOAD_DIR);

    init_documents();
    httplib::Server svr;

    // ---------- Логин ----------
    svr.Post("/login", [](const httplib::Request& req, httplib::Response& res) {
        std::string username = req.get_param_value("username");
        std::string password = req.get_param_value("password");

        auto user = login(username, password);
        if (user) {
            std::string sid = "sess_" + std::to_string(user->id) + "_" + Config::SECRET_KEY;
            sessions[sid] = *user;
            res.set_header("Set-Cookie", "session=" + sid + "; Path=/");
            res.set_content("Login successful. Role: " + user->role + "\nSession: " + sid, "text/plain");
        } else {
            res.status = 401;
            res.set_content("Invalid credentials", "text/plain");
        }
    });

    // ---------- Просмотр документа с проверкой доступа ----------
    svr.Get(R"(/document/(\d+))", [](const httplib::Request& req, httplib::Response& res) {
        try {
            int id = std::stoi(req.matches[1].str());

            auto session_id = get_session(req.get_header_value("Cookie"));

            if (!session_id || sessions.find(*session_id) == sessions.end()) {
                res.status = 401;
                res.set_content("Authentication required", "text/plain");
                return;
            }

            const User& current_user = sessions.at(*session_id);
            auto* document = get_document(id, &current_user);

            if (!document) {
                res.status = 404;
                res.set_content("Document not found or access denied", "text/plain");
                return;
            }

            res.set_content(
                "File: " + document->filename +
                "\nOwner ID: " + std::to_string(document->owner_id) +
                "\n\n" + document->content,
                "text/plain"
            );

        } catch (...) {
            res.status = 400;
            res.set_content("Invalid document ID", "text/plain");
        }
    });

    // ---------- Поиск (Format String) ----------
    svr.Get("/search", [](const httplib::Request& req, httplib::Response& res) {
        auto sid = get_session(req.get_header_value("Cookie"));
        if (!sid || sessions.find(*sid) == sessions.end()) {
            res.status = 401;
            res.set_content("Authentication required", "text/plain");
            return;
        }
        std::string q = req.get_param_value("q");
        if (q.empty()) q = "empty";
        res.set_content(search_documents(q), "text/html");
    });

    // ---------- Загрузка файла (Path Traversal) ----------
    svr.Post("/upload", [](const httplib::Request& req, httplib::Response& res) {
        auto sid = get_session(req.get_header_value("Cookie"));
        if (!sid || sessions.find(*sid) == sessions.end()) {
            res.status = 401;
            res.set_content("Authentication required", "text/plain");
            return;
        }
        std::string filename = req.get_param_value("filename");
        std::string content = req.get_param_value("content");

        if (filename.empty()) {
            res.status = 400;
            res.set_content("filename required", "text/plain");
            return;
        }

        if (!save_file(filename, content)) {
            res.status = 403;
            res.set_content("Invalid path or file could not be saved", "text/plain");
            return;
        }

        res.set_content("Uploaded: " + filename, "text/plain");
    });

    // ---------- Загрузка зашифрованного файла (Path Traversal) ----------
    svr.Post("/upload-encrypted", [](const httplib::Request& req, httplib::Response& res) {
        auto sid = get_session(req.get_header_value("Cookie"));
        if (!sid || sessions.find(*sid) == sessions.end()) {
            res.status = 401;
            res.set_content("Authentication required", "text/plain");
            return;
        }
        std::string filename = req.get_param_value("filename");
        std::string content = req.get_param_value("content");

        if (filename.empty()) {
            res.status = 400;
            return;
        }

        auto encrypted = encrypt(content);

        if (!encrypted || !save_file(filename, *encrypted)) {
            res.status = 400;
            res.set_content("Encryption or saving failed", "text/plain");
            return;
        }

        res.set_content("Encrypted file saved", "text/plain");
    });

    // ---------- Админская команда (Command Injection) ----------
    svr.Get("/admin/cmd", [](const httplib::Request& req, httplib::Response& res) {
        auto sid = get_session(req.get_header_value("Cookie"));
        if (!sid || sessions.find(*sid) == sessions.end()) {
            res.status = 401;
            res.set_content("Authentication required", "text/plain");
            return;
        }
        if (!is_admin(sessions.at(*sid).role)) {
            res.status = 403;
            res.set_content("Аccess denied", "text/plain");
            return;
        }
        std::string cmd = req.get_param_value("cmd");
        if (cmd.empty()) cmd = "id";
        std::string output = run_command(cmd);
        res.set_content(output, "text/plain");
    });

    // ---------- Чтение произвольного файла ----------
    svr.Get("/read", [](const httplib::Request& req, httplib::Response& res) {
        auto sid = get_session(req.get_header_value("Cookie"));
        if (!sid || sessions.find(*sid) == sessions.end()) {
            res.status = 401;
            res.set_content("Authentication required", "text/plain");
            return;
        }
        std::string path = req.get_param_value("path");

        if (path.empty()) {
            res.status = 400;
            res.set_content("path required", "text/plain");
            return;
        }

        auto content = read_file(path);

        if (!content) {
            res.status = 404;
            res.set_content("File not found or access denied", "text/plain");
            return;
        }

        res.set_content(*content, "text/plain");
    });

    // ---------- Простая главная ----------
    svr.Get("/", [](const httplib::Request&, httplib::Response& res) {
        res.set_content(
            "Vulnerable C++ Document Server (Lab)\n\n"
            "Endpoints:\n"
            "  POST /login          username=&password=\n"
            "  GET  /document/<id>\n"
            "  GET  /search?q=\n"
            "  POST /upload         filename=&content=\n"
            "  GET  /admin/cmd?cmd=\n"
            "  GET  /read?path=\n",
            "text/plain");
    });

    std::cout << "========================================\n"
              << " Vulnerable C++ Server started\n"
              << " Port: " << Config::PORT << "\n"
              << "========================================\n";
    svr.listen("0.0.0.0", Config::PORT);
}
