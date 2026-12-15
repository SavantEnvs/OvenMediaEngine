// RTCP compound packets as RtpRtcp::OnDataReceived hands them over from SRTCP: SR, RR + report
// blocks, SDES, NACK, PLI, FIR, REMB and transport-cc feedback. Input: one compound RTCP packet.
// The receiver is created per input; every parsed report is popped and printed.
#include <modules/rtp_rtcp/rtcp_receiver.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	RtcpReceiver receiver;
	if (receiver.ParseCompoundPacket(std::make_shared<ov::Data>(data, size)) == false)
	{
		return 0;
	}
	while (receiver.HasAvailableRtcpInfo())
	{
		auto info = receiver.PopRtcpInfo();
		if (info != nullptr)
		{
			info->GetPacketType();
			info->DebugPrint();
		}
	}
	return 0;
}
