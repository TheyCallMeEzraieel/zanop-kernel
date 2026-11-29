#pragma once

#include "../types.hpp"
#include "users.hpp"

namespace auth {
	
	bool login(const char* userName, const char* password);

	void logout();

	bool isAuthenticated();

	users::UserHandle getCurrentUser();
}
