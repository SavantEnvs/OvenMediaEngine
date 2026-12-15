// H.264 bitstream: Annex-B NAL splitting, NAL header, SPS (VUI/HRD), PPS, slice header, SEI and the
// avcC decoder configuration record. Input: an Annex-B elementary stream (or an avcC record).
#include <modules/bitstream/h264/h264_decoder_configuration_record.h>
#include <modules/bitstream/h264/h264_parser.h>
#include <modules/bitstream/nalu/nal_unit_splitter.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	auto avcc = std::make_shared<AVCDecoderConfigurationRecord>();
	avcc->Parse(std::make_shared<ov::Data>(data, size));
	NalUnitSplitter::Parse(data, size);
	H264Parser::CheckAnnexBKeyframe(data, size);

	// SPS/PPS that parse are collected into a record, the way the providers build one, so slice
	// headers are parsed against them.
	auto stream_avcc = std::make_shared<AVCDecoderConfigurationRecord>();
	for (const auto &index : H264Parser::FindNaluIndexes(data, size))
	{
		const uint8_t *nalu = data + index._payload_offset;
		size_t len			= index._payload_size;
		H264NalUnitHeader header;
		if (H264Parser::ParseNalUnitHeader(nalu, len, header) == false)
		{
			continue;
		}
		switch (static_cast<int>(header.GetNalUnitType()))
		{
			case 7: {
				H264SPS sps;
				if (H264Parser::ParseSPS(nalu, len, sps))
				{
					stream_avcc->AddSPS(std::make_shared<ov::Data>(nalu, len));
				}
				break;
			}
			case 8: {
				H264PPS pps;
				if (H264Parser::ParsePPS(nalu, len, pps))
				{
					stream_avcc->AddPPS(std::make_shared<ov::Data>(nalu, len));
				}
				break;
			}
			case 1:
			case 5: {
				H264SliceHeader slice_header;
				H264Parser::ParseSliceHeader(nalu, len, slice_header, stream_avcc);
				break;
			}
			case 6:
				H264Parser::IsRecoveryPointSei(nalu, len);
				break;
			default:
				break;
		}
	}
	return 0;
}
