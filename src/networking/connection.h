#pragma once

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <pcapplusplus/IpAddress.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/PcapFileDevice.h>

#include "client.h"
#include "protocol.h"
#include "remote_socket_status.h"
#include "../utils/ndpi.h"

class IProcessor;
class DnsManager;
class FileWriter;

namespace pcpp {
	class IPv4Layer;
}

class Connection : public std::enable_shared_from_this<Connection> {
	public:
		static constexpr unsigned int DEFAULT_MAX_SEGMENT_SIZE = 1400;

		enum class IpVersion {
			IPV4,
			IPV6
		};

	protected:
		std::shared_ptr<ProxyService> proxyService;

		unsigned long long orderNum{};
		pcpp::IPAddress srcIp;
		pcpp::IPAddress dstIp;
		uint16_t srcPort{};
		uint16_t dstPort{};
		std::atomic<RemoteSocketStatus> remoteSocketStatus = RemoteSocketStatus::CLOSED;
		std::chrono::system_clock::time_point connStartTime = std::chrono::system_clock::now();
		std::optional<std::chrono::system_clock::time_point> lastPacketSentTime;
		Protocol protocol;

		sockaddr_in originSockAddr{};
		unsigned int maxSegmentSize = DEFAULT_MAX_SEGMENT_SIZE;

		std::shared_mutex mutex{};

		std::atomic_uint64_t sentPacketCount = 0;
		std::atomic_uint64_t receivedPacketCount = 0;
		std::atomic_uint64_t sentBytes = 0;
		std::atomic_uint64_t receivedBytes = 0;

		ndpi::ndpi_detection_module_struct *ndpiStr = nullptr;
		std::unique_ptr<ndpi::ndpi_flow_struct, std::function<void(ndpi::ndpi_flow_struct *)>> ndpiFlow = nullptr;
		std::optional<ndpi::ndpi_protocol> ndpiProtocol{};
		std::shared_ptr<FileWriter> fileWriter;
		std::shared_ptr<DnsManager> dnsManager;
		std::shared_ptr<Client> client;

		std::set<std::string> domains{};
		std::vector<std::shared_ptr<IProcessor>> processors;

	public:
		Connection(
			std::shared_ptr<ProxyService> proxyService,
			std::shared_ptr<Client> client,
			pcpp::IPAddress src_ip,
			pcpp::IPAddress dst_ip,
			uint16_t src_port,
			uint16_t dst_port,
			Protocol protocol,
			ndpi::ndpi_detection_module_struct *ndpiStruct
		);

		virtual ~Connection() = default;

		template<typename T>
		std::shared_ptr<T> getProcessor() const {
			auto it = std::ranges::find_if(this->processors, [&](const auto& processor) { return static_cast<bool>(std::dynamic_pointer_cast<T>(processor)); });
			if (it != this->processors.end()) {
				return std::dynamic_pointer_cast<T>(*it);
			}

			return {};
		}

		virtual boost::asio::awaitable<void> processPacketFromDevice(pcpp::Layer *networkLayer) = 0;

		virtual boost::asio::awaitable<void> sendDataToRemote(std::span<const uint8_t> data) = 0;

		virtual boost::asio::awaitable<void> read() = 0;

		virtual void writeEvent() {}

		virtual void exceptionEvent() {}

		virtual std::unique_ptr<pcpp::Packet> encapsulateResponseDataToPacket(std::span<const uint8_t> data) = 0;

		virtual void sendDataToDevice(std::span<const uint8_t> data) = 0;

		virtual void sendToDevice(const pcpp::Packet &packet);

		void processDpi(const unsigned char *packetPtr, unsigned short packetLen);

		[[nodiscard]] virtual bool canRemove() const = 0;

		virtual void closeSocketSoft() = 0;

		[[nodiscard]] std::shared_lock<std::shared_mutex> getReadLock();

		[[nodiscard]] std::unique_lock<std::shared_mutex> getWriteLock();

		[[nodiscard]] const Protocol &getProtocol() const;

		[[nodiscard]] const std::chrono::system_clock::time_point &getStartTime() const;

		[[nodiscard]] const std::optional<std::chrono::system_clock::time_point> &getLastPacketSentTime() const;

		[[nodiscard]] const pcpp::IPAddress &getSrcIp() const;

		void setSrcIp(const pcpp::IPAddress &srcIp);

		[[nodiscard]] const pcpp::IPAddress &getDstIp() const;

		void setDstIp(const pcpp::IPAddress &dstIp);

		[[nodiscard]] uint16_t getSrcPort() const;

		void setSrcPort(uint16_t srcPort);

		[[nodiscard]] uint16_t getDstPort() const;

		void setDstPort(uint16_t dstPort);

		[[nodiscard]] RemoteSocketStatus getRemoteSocketStatus() const;

		void setRemoteSocketStatus(RemoteSocketStatus status);

		[[nodiscard]] const sockaddr_in& getDestSockAddr() const;

		[[nodiscard]] std::optional<ndpi::ndpi_protocol> getNdpiProtocol() const;

		void setPcapWriter(const std::shared_ptr<FileWriter> &pcapWriter);

		void setDnsManager(std::shared_ptr<DnsManager> dnsManager);

		[[nodiscard]] std::unique_ptr<ndpi::ndpi_flow_struct, std::function<void(ndpi::ndpi_flow_struct *)>>& getNdpiFlow();

		void log(const std::string& msg) const;

		bool isIpv6() const;

		[[nodiscard]] std::unique_ptr<pcpp::Layer> buildIpLayer();

		[[nodiscard]] std::shared_ptr<Client> getClient() const;

		virtual void closeAllForce() = 0;

		[[nodiscard]] unsigned long long getOrderNum() const;

		void setOrderNum(unsigned long long order_num);

		[[nodiscard]] std::atomic_uint64_t getSentPacketCount() const;

		[[nodiscard]] std::atomic_uint64_t getReceivedPacketCount() const;

		[[nodiscard]] std::atomic_uint64_t getSentBytes() const;

		[[nodiscard]] std::atomic_uint64_t getReceivedBytes() const;

		[[nodiscard]] std::shared_ptr<ProxyService> getProxyService() const;

		virtual void logToFile();
};
