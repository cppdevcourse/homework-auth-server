#pragma once
#include <set>
#include <map>
#include <optional>
#include <string>

namespace auth
{
namespace core
{

// TODO: добавьте объявления классов/функций

struct User
{
    std::string name;
    std::string password;

    bool operator==(const User& other) const;
    bool operator<(const User& other) const;
};

class UsersDatabase
{
public:
    UsersDatabase();

    bool TryAddUser(User&& user);
    bool TryRemoveUser(std::string_view username);
    std::optional<std::string_view> CheckUser(const User& user) const;

private:
    std::set<User> users_;
};

class SessionDatabase
{
public:
    SessionDatabase();

    std::string AddSession(std::string_view username);
    std::optional<std::string_view> SessionOwner(
        const std::string& session_id) const;
    bool TryRemoveSession(const std::string& session_id);
    void RemoveSessionsByUsername(std::string_view username);

private:
    std::map<std::string, std::string_view> sessions_;
    std::hash<std::string> hasher_;
};

void SetSuperUser(std::string_view username, std::string_view password);
bool IsSuperuserSession(std::string_view session_id);
bool TryAddUser(std::string_view username, std::string_view password);
bool TryRemoveUser(std::string_view username);
std::optional<std::string> TryAddSession(std::string_view username,
    std::string_view password);
bool TryRemoveSession(std::string_view session_id);

} // namespace core
} // namespace auth
