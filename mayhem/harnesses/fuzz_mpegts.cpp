// MPEG-TS depacketizer: TS packets, PAT/PMT/SCTE-35 sections, descriptors, PES, track detection.
// Input: a raw transport stream (as received over UDP/SRT). The first byte selects whether the
// datagram reorder buffer is enabled (as MPEG-TS-over-UDP providers do).
#include <modules/containers/mpegts/mpegts_depacketizer.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
	{
		return -1;
	}
	mpegts::MpegTsDepacketizer depacketizer;
	if (data[0] & 1)
	{
		depacketizer.EnablePacketReordering();
	}
	data++;
	size--;
	// Feed in chunks of 7 TS packets (a typical UDP datagram), the way the providers do.
	const size_t chunk = 188 * 7;
	for (size_t off = 0; off < size; off += chunk)
	{
		size_t n = std::min(chunk, size - off);
		depacketizer.AddPacket(std::make_shared<ov::Data>(data + off, n));
		while (depacketizer.IsSectionAvailable())
		{
			depacketizer.PopSection();
		}
		while (depacketizer.IsESAvailable())
		{
			depacketizer.PopES();
		}
	}
	std::map<uint16_t, std::shared_ptr<MediaTrack>> tracks;
	if (depacketizer.IsTrackInfoAvailable())
	{
		depacketizer.GetTrackList(&tracks);
	}
	return 0;
}
