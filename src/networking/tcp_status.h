#pragma once

#include <array>
#include <string>
#include "remote_socket_status.h"

enum class TcpStatus {
	CLOSED = 0,
	SYN_RECEIVED,
	ESTABLISHED,
	FIN_WAIT_1,
	FIN_WAIT_2,
	CLOSE_WAIT,
};

constexpr std::array<const char*, 6> TCP_STATUS_STRINGS = {
	"CLOSED",
	"SYN_RECEIVED",
	"ESTABLISHED",
	"FIN_WAIT_1",
	"FIN_WAIT_2",
	"CLOSE_WAIT",
};

inline std::string tcpStatusToString(TcpStatus status) {
	return TCP_STATUS_STRINGS.at(static_cast<size_t>(status));
}

inline TcpStatus tcpStatusFromString(std::string_view status) {
	const auto& iter = std::ranges::find_if(TCP_STATUS_STRINGS, [status](const auto& e) { return e == status; });
	if (iter != TCP_STATUS_STRINGS.end()) {
		return static_cast<TcpStatus>(std::distance(TCP_STATUS_STRINGS.begin(), iter));
	}
	throw std::invalid_argument("Invalid TCP status string");
}

inline RemoteSocketStatus tcpStatusToRemoteSocketStatus(TcpStatus tcpStatus) {
	RemoteSocketStatus status = RemoteSocketStatus::CLOSED;
	switch (tcpStatus) {
		case TcpStatus::SYN_RECEIVED:
			status = RemoteSocketStatus::INITIATING;
			break;
		case TcpStatus::ESTABLISHED:
		case TcpStatus::FIN_WAIT_1:
		case TcpStatus::FIN_WAIT_2:
		case TcpStatus::CLOSE_WAIT:
			status = RemoteSocketStatus::ESTABLISHED;
			break;
		case TcpStatus::CLOSED:
			status = RemoteSocketStatus::CLOSED;
			break;
	}

	return status;
}
