// RTSP framing (RTSP push provider / RTSP pull client): request and response messages, header
// fields, and interleaved $-framed RTP/RTCP data. Input: the TCP byte stream.
#include <modules/rtsp/rtsp_demuxer.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	RtspDemuxer demuxer;
	demuxer.AppendPacket(data, size);
	while (demuxer.IsAvailableMessage())
	{
		demuxer.PopMessage();
	}
	while (demuxer.IsAvailableData())
	{
		demuxer.PopData();
	}
	return 0;
}
