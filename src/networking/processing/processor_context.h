#pragma once

#include <memory>
#include <absl/container/flat_hash_map.h>

#include "../connection.h"

struct ProcessorInitContext {
	std::shared_ptr<Connection> connection;
};

struct ProcessorRuntimeContext {
	std::shared_ptr<Connection> connection;
	pcpp::Layer *origPacket = nullptr;
	std::reference_wrapper<boost::asio::io_context> ioContext;
	absl::flat_hash_map<std::string, std::string> meta{};
};
