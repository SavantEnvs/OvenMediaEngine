// The small codec parsers ingest feeds every frame or sequence header through: AV1 OBU stream
// (keyframe / sequence-header scan, sequence header) and av1C record, AAC AudioSpecificConfig and
// ADTS header, MP3, Opus and VP8 frame headers. The first byte selects the parser; the rest is
// the payload handed to it.
#include <modules/bitstream/aac/aac_adts.h>
#include <modules/bitstream/aac/audio_specific_config.h>
#include <modules/bitstream/av1/av1_decoder_configuration_record.h>
#include <modules/bitstream/av1/av1_parser.h>
#include <modules/bitstream/mp3/mp3_parser.h>
#include <modules/bitstream/opus/opus_parser.h>
#include <modules/bitstream/vp8/vp8_parser.h>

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
	const uint8_t selector = data[0];
	data++;
	size--;
	auto payload = std::make_shared<ov::Data>(data, size);
	switch (selector % 7)
	{
		case 0: {
			Av1Parser::IsKeyFrame(data, size);
			Av1Parser::HasSequenceHeaderObu(data, size);
			auto sequence_header = Av1Parser::ExtractFirstSequenceHeaderObu(payload);
			if (sequence_header != nullptr)
			{
				Av1Parser::ParseSequenceHeaderSummary(sequence_header);
			}
			break;
		}
		case 1:
			Av1Parser::ParseSequenceHeaderSummary(data, size);
			break;
		case 2: {
			AV1DecoderConfigurationRecord record;
			record.Parse(payload);
			break;
		}
		case 3: {
			AudioSpecificConfig config;
			if (config.Parse(payload))
			{
				config.Samplerate();
			}
			AACAdts adts;
			AACAdts::Parse(data, size, adts);
			break;
		}
		case 4: {
			MP3Parser parser;
			MP3Parser::Parse(data, size, parser);
			break;
		}
		case 5: {
			OPUSParser parser;
			OPUSParser::Parse(data, size, parser);
			break;
		}
		default: {
			VP8Parser parser;
			bool key_frame = false;
			VP8Parser::ParseKeyFrame(data, size, key_frame);
			VP8Parser::Parse(data, size, parser);
			break;
		}
	}
	return 0;
}
