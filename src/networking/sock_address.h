#pragma once

#include "pcapplusplus/IpAddress.h"

struct SocketAddress {
	const pcpp::IPAddress srcIp{};
	const pcpp::IPAddress dstIp{};
	const uint16_t srcPort{};
	const uint16_t dstPort{};
};
