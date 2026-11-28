#include "logger.h"

#include <iostream>
#include <mutex>

Logger & Logger::get() {
	static Logger logger{};

	return logger;
}

void Logger::log(const std::string &message) {
	const std::scoped_lock lock(this->mutex);
	// logs.emplace_back(message);
	std::cout << message << std::endl;
	for (const auto &callback : this->callbacks) {
		callback->operator()(message);
	}
}

void Logger::registerEventCallback(const OnLogCallback &callback) {
	const std::scoped_lock lock(this->mutex);
	this->callbacks.emplace(callback);
}

void Logger::unregisterEventCallback(OnLogCallback callback) {
	const std::scoped_lock lock(this->mutex);
	const auto iter = std::ranges::find_if(this->callbacks, [&callback](const auto& e) { return e == callback; });
	if (iter != this->callbacks.end()) {
		this->callbacks.erase(iter);
	}
}
