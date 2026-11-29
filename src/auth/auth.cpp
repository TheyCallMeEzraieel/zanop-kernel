#include "../types.hpp"
#include "users.hpp"
#include "users_manager.hpp"
#include "auth.hpp"

namespace auth {
	
	static users::UserHandle currentUser{users::INVALID_SLOT, 0};
	
	bool login(const char* userName, const char* password) {
		if (userName == nullptr || password == nullptr)
			return false;
		if (userName[0] == '\0' || password[0] == '\0')
			return false;
		if (isAuthenticated())
			return false;
		users::UserHandle uHandle = users::getUserHandleByName(userName);
		users::User loggedInUser{};
		if (!users::pullUser(uHandle, loggedInUser))
			return false;
		// verify password progress
		return true;
	}

	void logout() {
		currentUser = {users::INVALID_SLOT, 0};
	}

	bool isAuthenticated() {
		users::User user{};
		return users::pullUser(currentUser, user);
	}

	users::UserHandle getCurrentUser() {
		if (isAuthenticated())
			return currentUser;
		else
			return currentUser = {users::INVALID_SLOT, 0};
	}
}
