// HPACK (HTTP/2 header compression): indexed/literal header fields, Huffman strings, integer
// encoding and the dynamic table. Input: a sequence of header blocks, each prefixed with a 2-byte
// big-endian length, decoded in order by one decoder (the dynamic table persists across blocks on a
// connection, as in Http2Connection). The decoder is created per input.
#include <modules/http/hpack/decoder.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	// 4096 is the HTTP/2 default SETTINGS_HEADER_TABLE_SIZE (RFC 9113 6.5.2).
	http::hpack::Decoder decoder(4096);
	size_t off = 0;
	while (off + 2 <= size)
	{
		size_t len = (static_cast<size_t>(data[off]) << 8) | data[off + 1];
		off += 2;
		len = std::min(len, size - off);
		std::vector<http::hpack::HeaderField> fields;
		if (decoder.Decode(std::make_shared<ov::Data>(data + off, len), fields, 64) == false)
		{
			break;
		}
		off += len;
	}
	return 0;
}
