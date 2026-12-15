// H.265 bitstream: NAL header, VPS/SPS/PPS (profile-tier-level, short-term RPS, VUI/HRD), slice
// segment header and the hvcC decoder configuration record. Input: an Annex-B elementary stream
// (or an hvcC record).
#include <modules/bitstream/h264/h264_parser.h>
#include <modules/bitstream/h265/h265_decoder_configuration_record.h>
#include <modules/bitstream/h265/h265_parser.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	auto hvcc = std::make_shared<HEVCDecoderConfigurationRecord>();
	hvcc->Parse(std::make_shared<ov::Data>(data, size));
	H265Parser::CheckKeyframe(data, size);

	auto stream_hvcc = std::make_shared<HEVCDecoderConfigurationRecord>();
	// Annex-B start-code scanning is codec independent; OME uses the same splitter for both.
	for (const auto &index : H264Parser::FindNaluIndexes(data, size))
	{
		const uint8_t *nalu = data + index._payload_offset;
		size_t len			= index._payload_size;
		H265NalUnitHeader header;
		if (H265Parser::ParseNalUnitHeader(nalu, len, header) == false)
		{
			continue;
		}
		const int type = static_cast<int>(header.GetNalUnitType());
		if (type == 32)
		{
			H265VPS vps;
			if (H265Parser::ParseVPS(nalu, len, vps))
			{
				stream_hvcc->AddNalUnit(H265NALUnitType::VPS, std::make_shared<ov::Data>(nalu, len));
			}
		}
		else if (type == 33)
		{
			H265SPS sps;
			if (H265Parser::ParseSPS(nalu, len, sps))
			{
				stream_hvcc->AddNalUnit(H265NALUnitType::SPS, std::make_shared<ov::Data>(nalu, len));
			}
		}
		else if (type == 34)
		{
			H265PPS pps;
			if (H265Parser::ParsePPS(nalu, len, pps))
			{
				stream_hvcc->AddNalUnit(H265NALUnitType::PPS, std::make_shared<ov::Data>(nalu, len));
			}
		}
		else if (type < 32)
		{
			H265SliceHeader slice_header;
			H265Parser::ParseSliceHeader(nalu, len, slice_header, stream_hvcc);
		}
	}
	return 0;
}
