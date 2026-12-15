// RTP packets + RTP payload depacketizers, the WebRTC/WHIP and RTSP-pull media path
// (WebRTCStream::OnRtpFrameReceived, RtspcStream): RtpPacket::Parse (header, CSRCs, extensions,
// padding), then RtpDepacketizingManager::Create(type)->ParseAndAssembleFrame over the payloads of
// one frame (H.264 FU-A/STAP-A, H.265 AP/FU, VP8 descriptor, AV1 aggregation, Opus, MPEG4-generic
// AU headers).
// Input: byte 0 picks the depacketizer, the rest is a sequence of RTP packets, each prefixed with a
// 2-byte big-endian length. Packets are collected until one has the marker bit (end of frame, as the
// RTP frame jitter buffer does) and the frame's payloads are depacketized. The depacketizer is
// created per input.
#include <modules/rtp_rtcp/rtp_depacketizing_manager.h>
#include <modules/rtp_rtcp/rtp_packet.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

using Type = RtpDepacketizingManager::SupportedDepacketizerType;
static const Type kTypes[] = {Type::H264, Type::H265, Type::VP8, Type::AV1, Type::OPUS, Type::MPEG4_GENERIC_AUDIO};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
	{
		return -1;
	}
	auto depacketizer = RtpDepacketizingManager::Create(kTypes[data[0] % (sizeof(kTypes) / sizeof(kTypes[0]))]);
	if (depacketizer == nullptr)
	{
		return 0;
	}
	std::vector<std::shared_ptr<ov::Data>> payload_list;
	size_t off = 1;
	while (off + 2 <= size)
	{
		size_t len = (static_cast<size_t>(data[off]) << 8) | data[off + 1];
		off += 2;
		len = std::min(len, size - off);
		RtpPacket packet;
		bool parsed = packet.Parse(std::make_shared<ov::Data>(data + off, len));
		off += len;
		if (parsed == false)
		{
			continue;
		}
		payload_list.push_back(std::make_shared<ov::Data>(packet.Payload(), packet.PayloadSize()));
		if (packet.Marker())
		{
			depacketizer->ParseAndAssembleFrame(payload_list);
			payload_list.clear();
		}
	}
	if (payload_list.empty() == false)
	{
		depacketizer->ParseAndAssembleFrame(payload_list);
	}
	depacketizer->GetDecodingParameterSetsToAnnexB();
	return 0;
}
