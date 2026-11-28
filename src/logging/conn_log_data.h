#pragma once

#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

template<std::input_iterator Iter>
struct ConnLogData {
	uint64_t connStartTime{};
	uint64_t connCloseTime{};
	std::string clientIp{};
	std::string sourceIp{};
	uint16_t srcPort{};
	std::string dstIp{};
	uint16_t dstPort{};
	std::string protocol{};
	uint64_t bytesSent{};
	uint64_t bytesReceived{};
	uint64_t packetsSent{};
	uint64_t packetsReceived{};
	nlohmann::json ndpiResponse{};
	std::ranges::subrange<Iter> domains{};
};
