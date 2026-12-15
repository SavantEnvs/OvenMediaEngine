// WebSocket frames (WebRTC signalling, LLHLS/WS endpoints): header, extended length, mask and
// payload accumulation. Input: the byte stream after the upgrade; frames are parsed back to back,
// each continuing with the bytes the previous one did not consume, as WebSocketSession does.
#include <modules/http/protocol/web_socket/web_socket_frame.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	using http::prot::ws::Frame;
	using http::prot::ws::FrameParseStatus;
	size_t off = 0;
	while (off < size)
	{
		Frame frame;
		ssize_t read_bytes = 0;
		if (frame.Process(std::make_shared<ov::Data>(data + off, size - off), &read_bytes) == false)
		{
			break;
		}
		if (read_bytes <= 0 || frame.GetStatus() != FrameParseStatus::Completed)
		{
			break;
		}
		off += static_cast<size_t>(read_bytes);
	}
	return 0;
}
