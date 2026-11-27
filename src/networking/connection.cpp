#include "connection.h"

#include <format>
#include <utility>
#include <pcapplusplus/IPv4Layer.h>
#include <pcapplusplus/IPv6Layer.h>

#include "client.h"
#include "../logging/logger.h"
#include "remote_socket_status.h"
#include "../logging/file_writer.h"
#include "proxy_service.h"
#include "processing/iprocessor.h"

Connection::Connection(
	std::shared_ptr<ProxyService> proxyService,
	std::shared_ptr<Client> client,
	pcpp::IPAddress src_ip,
	pcpp::IPAddress dst_ip,
	uint16_t src_port,
	uint16_t dst_port,
	Protocol protocol,
	ndpi::ndpi_detection_module_struct *ndpiStruct
) :
	proxyService(proxyService),
	srcIp(src_ip),
	dstIp(dst_ip),
	srcPort(src_port),
	dstPort(dst_port),
	protocol(protocol),
	ndpiStr(ndpiStruct),
	client(std::move(client)) {

	ndpiFlow = std::unique_ptr<ndpi::ndpi_flow_struct, std::function<void(ndpi::ndpi_flow_struct *)>>(
		new ndpi::ndpi_flow_struct{},
		ndpi::ndpi_free_flow
	);
}

void Connection::sendToDevice(const pcpp::Packet &packet) {
	pcpp::RawPacket rawPacket(packet.getRawPacket()->getRawData(),
		packet.getRawPacket()->getRawDataLen(),
		packet.getRawPacket()->getPacketTimeStamp(),
		false,
		isIpv6() ? pcpp::LINKTYPE_IPV6 : pcpp::LINKTYPE_IPV4);
	fileWriter->writePacket(rawPacket);

	lastPacketSentTime = std::chrono::system_clock::now();

	if (!this->client->getTlsConnection()->is_active()) {
		return;
	}

	try {
		this->client->getTlsConnection()->send(
			std::span(packet.getRawPacketReadOnly()->getRawData(), packet.getRawPacketReadOnly()->getRawDataLen())
		);
	} catch (const std::exception &e) {
		log("failed to send data, closing connection");
		closeAllForce();
	}

	processDpi(packet.getRawPacketReadOnly()->getRawData(), packet.getRawPacketReadOnly()->getRawDataLen());
	++receivedPacketCount;
}

void Connection::processDpi(const unsigned char *packetPtr, const unsigned short packetLen) {
	this->ndpiProtocol = ndpi::ndpi_detection_process_packet(
		this->ndpiStr,
		this->ndpiFlow.get(),
		packetPtr,
		packetLen,
		std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()),
		nullptr
	);
}

std::shared_lock<std::shared_mutex> Connection::getReadLock() {
	return std::shared_lock(mutex);
}

std::unique_lock<std::shared_mutex> Connection::getWriteLock() {
	return std::unique_lock(mutex);
}

const Protocol & Connection::getProtocol() const {
	return protocol;
}

const std::chrono::system_clock::time_point & Connection::getStartTime() const {
	return connStartTime;
}

const std::optional<std::chrono::system_clock::time_point> & Connection::getLastPacketSentTime() const {
	return lastPacketSentTime;
}

const pcpp::IPAddress & Connection::getSrcIp() const {
	return srcIp;
}

void Connection::setSrcIp(const pcpp::IPAddress &srcIp) {
	Connection::srcIp = srcIp;
}

const pcpp::IPAddress & Connection::getDstIp() const {
	return dstIp;
}

void Connection::setDstIp(const pcpp::IPAddress &dstIp) {
	Connection::dstIp = dstIp;
}

uint16_t Connection::getSrcPort() const {
	return srcPort;
}

void Connection::setSrcPort(uint16_t srcPort) {
	Connection::srcPort = srcPort;
}

uint16_t Connection::getDstPort() const {
	return dstPort;
}

void Connection::setDstPort(uint16_t dstPort) {
	Connection::dstPort = dstPort;
}

RemoteSocketStatus Connection::getRemoteSocketStatus() const {
	return remoteSocketStatus;
}

void Connection::setRemoteSocketStatus(RemoteSocketStatus status) {
	if (this->remoteSocketStatus == status) {
		return;
	}
	auto old = this->remoteSocketStatus.load();
	remoteSocketStatus = status;
	log("Remote socket status changed from " + remoteSocketStatusToString(old) + " to " + remoteSocketStatusToString(status));
	std::ranges::for_each(this->processors, [&](auto &proc) { proc->onClientConnectionChanged(old, status); });
}

const sockaddr_in & Connection::getDestSockAddr() const {
	return originSockAddr;
}

std::optional<ndpi::ndpi_protocol> Connection::getNdpiProtocol() const {
	return ndpiProtocol;
}

void Connection::setPcapWriter(const std::shared_ptr<FileWriter> &pcapWriter) {
	Connection::fileWriter = pcapWriter;
}

void Connection::setDnsManager(std::shared_ptr<DnsManager> dnsManager) {
	this->dnsManager = std::move(dnsManager);
}

std::unique_ptr<ndpi::ndpi_flow_struct, std::function<void(ndpi::ndpi_flow_struct *)>>& Connection::getNdpiFlow() {
	return ndpiFlow;
}

void Connection::log(const std::string &msg) const {
	Logger::get().log(
		std::format("[{}:{} -> {}:{} {}] {}", srcIp.toString(), srcPort, dstIp.toString(), dstPort, protocol == Protocol::TCP ? "TCP" : "UDP", msg)
	);
}

bool Connection::isIpv6() const {
	return srcIp.getType() == pcpp::IPAddress::IPv6AddressType;
}

std::unique_ptr<pcpp::Layer> Connection::buildIpLayer() {
	if (isIpv6()) {
		auto ipLayer = std::make_unique<pcpp::IPv6Layer>(dstIp.getIPv6(), srcIp.getIPv6());
		ipLayer->getIPv6Header()->hopLimit = 64;
		ipLayer->getIPv6Header()->nextHeader = this->protocol == Protocol::TCP ? pcpp::PACKETPP_IPPROTO_TCP : pcpp::PACKETPP_IPPROTO_UDP;

		return ipLayer;
	}

	auto ipLayer = std::make_unique<pcpp::IPv4Layer>(dstIp.getIPv4(), srcIp.getIPv4());
	ipLayer->getIPv4Header()->timeToLive = 64;
	ipLayer->getIPv4Header()->protocol = this->protocol == Protocol::TCP ? pcpp::PACKETPP_IPPROTO_TCP : pcpp::PACKETPP_IPPROTO_UDP;

	return ipLayer;
}

std::shared_ptr<Client> Connection::getClient() const {
	return client;
}

unsigned long long Connection::getOrderNum() const {
	return orderNum;
}

void Connection::setOrderNum(unsigned long long order_num) {
	orderNum = order_num;
}

std::atomic_uint64_t Connection::getSentPacketCount() const {
	return sentPacketCount.load();
}

std::atomic_uint64_t Connection::getReceivedPacketCount() const {
	return receivedPacketCount.load();
}

std::atomic_uint64_t Connection::getSentBytes() const {
	return sentBytes.load();
}

std::atomic_uint64_t Connection::getReceivedBytes() const {
	return receivedBytes.load();
}

std::shared_ptr<ProxyService> Connection::getProxyService() const {
	return proxyService;
}

void Connection::logToFile() {
	if (remoteSocketStatus != RemoteSocketStatus::CLOSED) {
		return;
	}

	std::unique_ptr<ndpi::ndpi_serializer> ndpiSerializer = std::make_unique<ndpi::ndpi_serializer>();
	ndpi::ndpi_init_serializer(ndpiSerializer.get(), ndpi::ndpi_serialization_format::ndpi_serialization_format_json);
	ndpi::ndpi_dpi2json(ndpiStr, ndpiFlow.get(), *ndpiProtocol, ndpiSerializer.get());
	std::uint32_t length{};
	char *buf = ndpi::ndpi_serializer_get_buffer(ndpiSerializer.get(), &length);
	std::istringstream stream(buf);
	nlohmann::json json;
	stream >> json;

	this->fileWriter->writeConnectionLog(
		connStartTime.time_since_epoch().count() / 1'000'000,
		std::chrono::system_clock::now().time_since_epoch().count() / 1'000'000,
		this->client->getClientIp().toString(),
		this->srcIp.toString(),
		this->srcPort,
		this->dstIp.toString(),
		this->dstPort,
		this->protocol == Protocol::TCP ? "TCP" : "UDP",
		this->sentBytes.load(),
		this->receivedBytes.load(),
		this->sentPacketCount.load(),
		this->receivedPacketCount.load(),
		this->domains,
		json
	);
}
