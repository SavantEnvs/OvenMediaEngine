// HTTP/2 frame layer as HttpConnection reads it from a client: Http2Frame::AppendData (9-byte frame
// header, length limit, payload accumulation across reads), then the typed frame's ParsePayload as
// HttpStream::OnFrameReceived does via GetFrameAs<> (DATA/HEADERS padding and priority, SETTINGS,
// PING, GOAWAY, RST_STREAM, PRIORITY, WINDOW_UPDATE, PUSH_PROMISE, CONTINUATION).
// Input: byte 0 sets the read size (1..256 bytes per AppendData call, to exercise partial headers
// and payloads); the rest is the client's byte stream after the connection preface. A frame is
// created per frame and nothing outlives the input.
#include <modules/http/protocol/http2/http2_frame.h>
#include <modules/http/protocol/http2/frames/http2_frames.h>

#include "fuzz_common.h"

using namespace http::prot::h2;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

static void ParseTyped(const std::shared_ptr<Http2Frame> &frame)
{
	std::shared_ptr<Http2Frame> typed;
	switch (frame->GetType())
	{
		case Http2Frame::Type::Data: typed = frame->GetFrameAs<Http2DataFrame>(); break;
		case Http2Frame::Type::Headers: typed = frame->GetFrameAs<Http2HeadersFrame>(); break;
		case Http2Frame::Type::Priority: typed = frame->GetFrameAs<Http2PriorityFrame>(); break;
		case Http2Frame::Type::RstStream: typed = frame->GetFrameAs<Http2RstStreamFrame>(); break;
		case Http2Frame::Type::Settings: typed = frame->GetFrameAs<Http2SettingsFrame>(); break;
		case Http2Frame::Type::PushPromise: typed = frame->GetFrameAs<Http2PushPromiseFrame>(); break;
		case Http2Frame::Type::Ping: typed = frame->GetFrameAs<Http2PingFrame>(); break;
		case Http2Frame::Type::GoAway: typed = frame->GetFrameAs<Http2GoAwayFrame>(); break;
		case Http2Frame::Type::WindowUpdate: typed = frame->GetFrameAs<Http2WindowUpdateFrame>(); break;
		case Http2Frame::Type::Continuation: typed = frame->GetFrameAs<Http2ContinuationFrame>(); break;
		default: break;
	}
	if (typed != nullptr)
	{
		typed->ToString();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
	{
		return -1;
	}
	const size_t chunk = static_cast<size_t>(data[0]) + 1;
	std::shared_ptr<Http2Frame> frame;
	size_t off = 1;
	while (off < size)
	{
		size_t len = std::min(chunk, size - off);
		auto slice = std::make_shared<ov::Data>(data + off, len);
		// One read may hold the end of one frame and the start of the next, as in HttpConnection.
		while (slice->GetLength() > 0)
		{
			if (frame == nullptr)
			{
				frame = std::make_shared<Http2Frame>();
			}
			ssize_t consumed = frame->AppendData(slice);
			if (consumed < 0)
			{
				return 0;  // the connection is closed with GOAWAY
			}
			if (frame->GetParsingState() == Http2Frame::ParsingState::Completed)
			{
				ParseTyped(frame);
				frame = nullptr;
			}
			else if (frame->GetParsingState() == Http2Frame::ParsingState::Error)
			{
				return 0;
			}
			if (consumed == 0 || static_cast<size_t>(consumed) >= slice->GetLength())
			{
				break;
			}
			slice = slice->Subdata(consumed);
		}
		off += len;
	}
	return 0;
}
