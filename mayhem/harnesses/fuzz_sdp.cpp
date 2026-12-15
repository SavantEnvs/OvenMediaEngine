// SDP (WHIP offers, WebRTC signalling): session/media lines and attributes; a description that
// parses is serialized again, as the signalling server does when it builds an answer.
#include <modules/sdp/session_description.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	auto sdp = std::make_shared<SessionDescription>(SessionDescription::SdpType::Offer);
	if (sdp->FromString(ov::String(reinterpret_cast<const char *>(data), size)))
	{
		sdp->ToString();
	}
	return 0;
}
