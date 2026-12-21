#pragma once

#include <cstdint>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

#include "command.hpp"

namespace auth
{
namespace core
{
using SessionId = std::uint64_t;

class User
{
    std::string password_;
    bool isAdmin_;

public:
    explicit User(std::string_view pass, bool admin);
    bool CheckPassword(std::string_view pass) const noexcept;
    bool IsAdmin() const noexcept;
};

class UserStorage
{
    bool hasAdmin_ = false;
    std::unordered_map<std::string, User> nameToUser_;

public:
    enum class DeleteResult
    {
        Ok,
        NotFound,
        IsAdmin
    };
    bool AddUser(std::string_view login, std::string_view pass);
    bool AddAdmin(std::string_view login, std::string_view pass);
    bool CheckCredentials(std::string_view login, std::string_view pass) const;
    bool IsAdmin(std::string_view login) const;
    DeleteResult DeleteUser(std::string_view login);
};

class SessionStorage
{
    std::mt19937_64 gen_;
    std::unordered_map<SessionId, std::string> idToUser_;
    std::unordered_map<std::string, std::unordered_set<SessionId>>
        userToSessions_;

public:
    SessionStorage();
    SessionId CreateSession(std::string_view login);
    std::optional<std::string_view> FindUser(SessionId id) const;
    bool RemoveSession(SessionId id);
    void RemoveUserSessions(std::string_view login);
};

class AuthManager
{
    void RequireAdmin(std::string_view rawSessionId) const;
    UserStorage users_;
    SessionStorage sessions_;

public:
    void AddAdmin(std::string_view login, std::string_view pass);
    SessionId Login(const server::args::Login& args);
    void Logout(const server::args::Logout& args);
    void AddUser(const server::args::Adduser& args);
    void DelUser(const server::args::Deluser& args);
};

} // namespace core
} // namespace auth
