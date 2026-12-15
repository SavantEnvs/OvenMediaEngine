// RTMP v2 chunk stream (modules/rtmp_v2): basic/message headers, extended timestamps, message
// reassembly; every completed message payload is decoded as AMF0, as the RTMP provider does for
// command/data messages. Input: the byte stream after the RTMP handshake.
#include <modules/rtmp_v2/amf0/amf_document.h>
#include <modules/rtmp_v2/chunk/rtmp_chunk_parser.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	using Parser = modules::rtmp::ChunkParser;
	Parser parser(128);
	auto buffer = std::make_shared<ov::Data>(data, size);
	size_t offset = 0;
	while (offset < size)
	{
		size_t used = 0;
		auto rest = buffer->Subdata(offset);
		auto result = parser.Parse(rest, &used);
		if (result == Parser::ParseResult::Error)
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
			modules::rtmp::AmfDocument document;
			document.Decode(stream);
		}
		if (result == Parser::ParseResult::NeedMoreData || used == 0)
		{
			break;
		}
		offset += used;
	}
	return 0;
}
