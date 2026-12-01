#include "auth.hpp"

namespace auth
{
namespace core
{

// TODO: добавьте определения классов/функций

bool User::operator==(const User& other) const
{
    return name == other.name;
}

bool User::operator<(const User& other) const
{
    return name < other.name;
}

UsersDatabase::UsersDatabase() : users_{std::set<User>()}
{
}

bool UsersDatabase::TryAddUser(User&& user)
{
    if (CheckUser(user))
    {
        users_.insert(std::move(user));
        return true;
    }
    return false;
}

bool UsersDatabase::TryRemoveUser(std::string_view username)
{
    auto tmp = User{std::string{username}, std::string{}};
    if (CheckUser(tmp))
    {
        users_.erase(tmp);
        return true;
    }
    return false;
}

std::optional<std::string_view> UsersDatabase::CheckUser(const User& user) const
{
    auto it = users_.find(user);
    if (it == users_.end())
    {
        return std::nullopt;
    }
    return it->name;
}

SessionDatabase::SessionDatabase()
    : sessions_{std::map<std::string, std::string_view>()}
{
}

std::string SessionDatabase::AddSession(std::string_view username)
{
    std::string result = std::to_string(sessions_.size()) + ":" +
                         std::to_string(hasher_(std::string{username}));
    sessions_[result] = username;
    return result;
}

std::optional<std::string_view> SessionDatabase::SessionOwner(
    const std::string& session_id) const
{
    if (sessions_.count(session_id) == 0)
    {
        return std::nullopt;
    }
    return sessions_.at(session_id);
}

bool SessionDatabase::TryRemoveSession(const std::string& session_id)
{
    return sessions_.erase(session_id) != 0;
}

void SessionDatabase::RemoveSessionsByUsername(std::string_view username)
{
    for (auto it = sessions_.begin(); it != sessions_.end(); ++it)
    {
        if (it->second == username)
        {
            it = sessions_.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

static User superuser;
static UsersDatabase users_database{};
static SessionDatabase session_database{};

static User MakeUser(std::string_view username, std::string_view password)
{
    return User{std::string{username}, std::string{password}};
}

void SetSuperUser(std::string_view username, std::string_view password)
{
    superuser = MakeUser(username, password);
}

bool IsSuperuserSession(std::string_view session_id)
{
    auto opt_username = session_database.SessionOwner(std::string{session_id});
    if (opt_username)
    {
        return opt_username.value() == superuser.name;
    }
    return false;
}

bool TryAddUser(std::string_view username, std::string_view password)
{
    return users_database.TryAddUser(MakeUser(username, password));
}

bool TryRemoveUser(std::string_view username)
{
    if (username == superuser.name)
    {
        return false;
    }
    if (users_database.TryRemoveUser(username))
    {
        session_database.RemoveSessionsByUsername(username);
        return true;
    }
    return false;
}

std::optional<std::string> TryAddSession(std::string_view username,
    std::string_view password)
{
    auto opt_name = users_database.CheckUser(MakeUser(username, password));
    if (opt_name)
    {
        return session_database.AddSession(opt_name.value());
    }
    return std::nullopt;
}

bool TryRemoveSession(std::string_view username)
{
    return session_database.TryRemoveSession(std::string{username});
}

} // namespace core
} // namespace auth
