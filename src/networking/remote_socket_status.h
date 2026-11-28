#pragma once

#include <array>
#include <string>
#include <stdexcept>

enum class RemoteSocketStatus {
	INITIATING,
	ESTABLISHED,
	CLOSED,
};

constexpr std::array<const char*, 3> REMOTE_SOCKET_STRINGS = {
	"INITIATING",
	"ESTABLISHED",
	"CLOSED",
};

inline std::string remoteSocketStatusToString(RemoteSocketStatus status) {
	return REMOTE_SOCKET_STRINGS.at(static_cast<size_t>(status));
}

inline RemoteSocketStatus remoteSocketStatusFromString(std::string_view status) {
	const auto& iter = std::ranges::find_if(REMOTE_SOCKET_STRINGS, [status] (const auto& e) { return e == status; });
	if (iter != REMOTE_SOCKET_STRINGS.end()) {
		return static_cast<RemoteSocketStatus>(std::distance(REMOTE_SOCKET_STRINGS.begin(), iter));
	}
	throw std::invalid_argument("Invalid remote socket status string");
}
