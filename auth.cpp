#include "auth.hpp"
#include <charconv>
#include <system_error>

namespace auth
{
namespace core
{
SessionId ParseSessionId(std::string_view str)
{
    if (str.empty())
    {
        throw std::runtime_error("invalid session id");
    }
    SessionId id = 0;
    auto begin = str.data();
    auto end = begin + str.size();
    auto res = std::from_chars(begin, end, id);
    if (res.ec != std::errc{} || res.ptr != end)
    {
        throw std::runtime_error("invalid session id");
    }
    return id;
}

User::User(std::string_view pass, bool admin) : password_(pass), isAdmin_(admin)
{
}

bool User::CheckPassword(std::string_view pass) const noexcept
{
    return pass == password_;
}

bool User::IsAdmin() const noexcept
{
    return isAdmin_;
}

bool UserStorage::AddUser(std::string_view login, std::string_view pass)
{
    return nameToUser_.try_emplace(std::string(login), pass, false).second;
}

bool UserStorage::AddAdmin(std::string_view login, std::string_view pass)
{
    if (hasAdmin_)
    {
        return false;
    }
    auto inserted =
        nameToUser_.try_emplace(std::string(login), pass, true).second;
    if (inserted)
    {
        hasAdmin_ = true;
    }
    return inserted;
}

bool UserStorage::CheckCredentials(std::string_view login,
    std::string_view pass) const
{
    auto it = nameToUser_.find(std::string(login));
    return it != nameToUser_.end() && it->second.CheckPassword(pass);
}

bool UserStorage::IsAdmin(std::string_view login) const
{
    auto it = nameToUser_.find(std::string(login));
    return it != nameToUser_.end() && it->second.IsAdmin();
}

UserStorage::DeleteResult UserStorage::DeleteUser(std::string_view login)
{
    auto it = nameToUser_.find(std::string(login));
    if (it == nameToUser_.end())
    {
        return DeleteResult::NotFound;
    }
    if (it->second.IsAdmin())
    {
        return DeleteResult::IsAdmin;
    }
    nameToUser_.erase(it);
    return DeleteResult::Ok;
}

SessionStorage::SessionStorage()
{
    std::random_device rd;
    auto seed = (static_cast<std::uint64_t>(rd()) << 32ULL) | rd();
    gen_.seed(seed);
}

SessionId SessionStorage::CreateSession(std::string_view login)
{
    std::uniform_int_distribution<SessionId> dist(1,
        std::numeric_limits<SessionId>::max());
    SessionId id = 0;
    do
    {
        id = dist(gen_);
    } while (idToUser_.find(id) != idToUser_.end());
    std::string username(login);
    userToSessions_[username].insert(id);
    idToUser_.emplace(id, std::move(username));
    return id;
}

std::optional<std::string_view> SessionStorage::FindUser(SessionId id) const
{
    auto it = idToUser_.find(id);
    if (it == idToUser_.end())
    {
        return std::nullopt;
    }
    return std::string_view{it->second};
}

bool SessionStorage::RemoveSession(SessionId id)
{
    auto it = idToUser_.find(id);
    if (it == idToUser_.end())
    {
        return false;
    }
    auto userIt = userToSessions_.find(it->second);
    if (userIt != userToSessions_.end())
    {
        userIt->second.erase(id);
        if (userIt->second.empty())
        {
            userToSessions_.erase(userIt);
        }
    }
    idToUser_.erase(it);
    return true;
}

void SessionStorage::RemoveUserSessions(std::string_view login)
{
    auto userIt = userToSessions_.find(std::string(login));
    if (userIt == userToSessions_.end())
    {
        return;
    }
    for (SessionId id : userIt->second)
    {
        idToUser_.erase(id);
    }
    userToSessions_.erase(userIt);
}

void AuthManager::AddAdmin(std::string_view login, std::string_view pass)
{
    if (!users_.AddAdmin(login, pass))
    {
        throw std::runtime_error("failed to add administrator");
    }
}

SessionId AuthManager::Login(const server::args::Login& args)
{
    if (!users_.CheckCredentials(args.username, args.password))
    {
        throw std::runtime_error("invalid username or password");
    }
    return sessions_.CreateSession(args.username);
}

void AuthManager::Logout(const server::args::Logout& args)
{
    auto id = ParseSessionId(args.sessionId);
    if (!sessions_.RemoveSession(id))
    {
        throw std::runtime_error("session not found");
    }
}

void AuthManager::AddUser(const server::args::Adduser& args)
{
    RequireAdmin(args.sessionId);
    if (!users_.AddUser(args.username, args.password))
    {
        throw std::runtime_error("user already exists");
    }
}

void AuthManager::DelUser(const server::args::Deluser& args)
{
    RequireAdmin(args.sessionId);
    switch (users_.DeleteUser(args.username))
    {
    case UserStorage::DeleteResult::Ok:
        sessions_.RemoveUserSessions(args.username);
        break;
    case UserStorage::DeleteResult::NotFound:
        throw std::runtime_error("user not found");
    case UserStorage::DeleteResult::IsAdmin:
        throw std::runtime_error("cannot delete administrator");
    }
}

void AuthManager::RequireAdmin(std::string_view rawSessionId) const
{
    auto id = ParseSessionId(rawSessionId);
    auto caller = sessions_.FindUser(id);
    if (!caller.has_value())
    {
        throw std::runtime_error("session not found");
    }
    if (!users_.IsAdmin(*caller))
    {
        throw std::runtime_error("permission denied");
    }
}

} // namespace core
} // namespace auth
