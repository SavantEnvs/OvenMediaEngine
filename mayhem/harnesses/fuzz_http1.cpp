// HTTP/1.1 request header parser (every OME HTTP listener) and response parser (HTTP client), plus
// ov::Url::Parse on the request target. The first byte picks the parser (bit 0) and the size of
// the slices the rest is delivered in (bits 1-7; 0 = all at once), like TCP segmentation.
#include <base/ovlibrary/url.h>
#include <modules/http/protocol/http1/http_request_parser.h>
#include <modules/http/protocol/http1/http_response_parser.h>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	OmeFuzzInitLogging();
	return 0;
}

template <typename T>
static void Feed(T &parser, const uint8_t *data, size_t size, size_t slice)
{
	size_t off = 0;
	while (off < size)
	{
		size_t n = std::min(slice, size - off);
		if (parser.AppendData(std::make_shared<ov::Data>(data + off, n)) < 0)
		{
			return;
		}
		if (parser.GetStatus() != http::StatusCode::PartialContent)
		{
			return;
		}
		off += n;
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
	{
		return -1;
	}
	const uint8_t mode = data[0];
	data++;
	size--;
	const size_t slice = (mode >> 1) ? (mode >> 1) : size + 1;
	if (mode & 1)
	{
		http::prot::h1::HttpResponseParser parser;
		Feed(parser, data, size, slice);
	}
	else
	{
		http::prot::h1::HttpRequestHeaderParser parser;
		Feed(parser, data, size, slice);
		if (parser.GetStatus() == http::StatusCode::OK)
		{
			ov::Url::Parse(parser.GetRequestTarget());
		}
	}
	return 0;
}
