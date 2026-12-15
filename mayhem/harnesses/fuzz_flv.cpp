// FLV audio/video tag bodies as carried in RTMP audio (8) / video (9) messages: the enhanced-RTMP
// flv_v2 parsers (AVC/HEVC/AV1 fourcc, multitrack, AAC; they call the decoder-configuration-record
// parsers) and the legacy flv VideoData/AudioData parsers. The first byte picks video/audio (bit 0)
// and v2/legacy (bit 1); the rest is the tag body, handed over the way RtmpChunkHandler::ParsePackets
// does (an ov::BitReader over the message payload).
#include <modules/containers/flv/flv_parser.h>
#include <modules/containers/flv_v2/flv_audio_parser.h>
#include <modules/containers/flv_v2/flv_video_parser.h>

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
	const uint8_t mode = data[0];
	auto payload	   = std::make_shared<ov::Data>(data + 1, size - 1);
	const bool video   = (mode & 1) == 0;
	if ((mode & 2) == 0)
	{
		ov::BitReader reader(payload);
		if (video)
		{
			modules::flv::VideoParser parser(0);
			parser.Parse(reader);
			parser.GetDataList();
		}
		else
		{
			modules::flv::AudioParser parser(1);
			parser.Parse(reader);
			parser.GetDataList();
		}
	}
	else if (video)
	{
		flv::VideoData video_data;
		video_data.Parse(payload);
	}
	else
	{
		flv::AudioData audio_data;
		audio_data.Parse(payload);
	}
	return 0;
}
