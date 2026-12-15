// OVT (OvenMediaEngine's origin-edge transport) as an edge reads it from the origin's TCP socket
// (OvtStream / OvtProvider): OvtDepacketizer::AppendPacket (fixed header, payload-length framing,
// message and media fragment reassembly, MediaPacket deserialization), draining messages and media
// packets in wire order as OvtStream does.
// Input: byte 0 sets the read size (1..256 bytes per AppendPacket call, as socket reads split the
// stream) and bit 7 of byte 1 picks the depacketizer role (messages + media for an edge,
// messages-only for an origin's publisher side); the rest is the stream. The depacketizer is created
// per input.
#include <modules/ovt_packetizer/ovt_depacketizer.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 2)
	{
		return -1;
	}
	const size_t chunk = static_cast<size_t>(data[0]) + 1;
	OvtDepacketizer depacketizer((data[1] & 0x80) ? OvtDepacketizer::MediaRole::MessagesOnly
												 : OvtDepacketizer::MediaRole::MessagesAndMedia);
	size_t off = 2;
	while (off < size)
	{
		size_t len = std::min(chunk, size - off);
		if (depacketizer.AppendPacket(data + off, len) == false)
		{
			break;  // the connection is dropped
		}
		off += len;
		while (depacketizer.IsAvailable())
		{
			if (depacketizer.IsAvailableMessage())
			{
				depacketizer.PopMessage();
			}
			else
			{
				depacketizer.PopMediaPacket();
			}
		}
	}
	return 0;
}
