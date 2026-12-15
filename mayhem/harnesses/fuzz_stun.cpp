// STUN/TURN messages (the first parser unauthenticated UDP/TCP traffic on the ICE port reaches):
// header, attribute TLVs (XOR addresses, username/text, error code, data, channel number, message
// integrity, fingerprint). Input: one datagram, parsed as IcePort does (StunMessage::Parse over an
// ov::ByteStream).
#include <modules/ice/stun/stun_message.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	auto packet = std::make_shared<ov::Data>(data, size);
	ov::ByteStream stream(packet.get());
	StunMessage message;
	if (message.Parse(stream))
	{
		message.ToString();
	}
	return 0;
}
