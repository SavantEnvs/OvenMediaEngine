// Legacy RTMP chunk stream (modules/rtmp) + its AMF0 decoder; driven like fuzz_rtmp_chunk.
#include <modules/rtmp/amf0/amf_document.h>
#include <modules/rtmp/chunk/rtmp_chunk_parser.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	RtmpChunkParser parser(128);
	auto buffer = std::make_shared<ov::Data>(data, size);
	size_t offset = 0;
	while (offset < size)
	{
		size_t used = 0;
		auto rest = buffer->Subdata(offset);
		auto result = parser.Parse(rest, &used);
		if (result == RtmpChunkParser::ParseResult::Error)
		{
			break;
		}
		while (parser.GetMessageCount() > 0)
		{
			auto message = parser.GetMessage();
			if (message == nullptr || message->payload == nullptr)
			{
				break;
			}
			ov::ByteStream stream(message->payload.get());
			AmfDocument document;
			document.Decode(stream);
		}
		if (result == RtmpChunkParser::ParseResult::NeedMoreData || used == 0)
		{
			break;
		}
		offset += used;
	}
	return 0;
}
