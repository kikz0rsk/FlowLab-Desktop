#pragma once

#include <iomanip>
#include <nlohmann/json.hpp>
#include <string>
#include <pcapplusplus/PcapFileDevice.h>

#include "conn_log_data.h"

class FileWriter {
	std::optional<pcpp::PcapNgFileWriterDevice> pcapWriter;
	std::ofstream connLog;
	std::string filename;

	public:
		explicit FileWriter() {
			std::stringstream buffer;
			const auto time = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
			const auto* localTime = std::localtime(&time);
			buffer << std::put_time(localTime, "%Y_%m_%d_%H_%M_%S");
			this->filename = "output_" + buffer.str() + ".pcapng";
			pcapWriter.emplace(filename);
			if (!pcapWriter->open()) {
				throw std::runtime_error("Failed to open pcap file for writing");
			}
			connLog.open("conn_log.txt", std::ios::app);
			if (!connLog.is_open()) {
				throw std::runtime_error("Failed to open connection log file for writing");
			}
		}

		template<std::input_iterator Iter>
		void writeConnectionLog(const ConnLogData<Iter>& data) {
			nlohmann::json json;
			json["connStartTime"] = data.connStartTime;
			json["connCloseTime"] = data.connCloseTime;
			json["clientIp"] = data.clientIp;
			json["sourceIp"] = data.sourceIp;
			json["srcPort"] = data.srcPort;
			json["dstIp"] = data.dstIp;
			json["dstPort"] = data.dstPort;
			json["protocol"] = data.protocol;
			json["bytesSent"] = data.bytesSent;
			json["bytesReceived"] = data.bytesReceived;
			json["packetsSent"] = data.packetsSent;
			json["packetsReceived"] = data.packetsReceived;

			nlohmann::json domainArray;
			std::ranges::copy(data.domains, std::back_inserter(domainArray));
			json["domains"] = domainArray;
			json["ndpiResponse"] = data.ndpiResponse;

			connLog << json.dump() << std::endl;
		}

		void writePacket(const pcpp::RawPacket &packet) {
			pcapWriter->writePacket(packet);
		}

		void close() {
			pcapWriter->close();
			connLog.close();
		}
};
