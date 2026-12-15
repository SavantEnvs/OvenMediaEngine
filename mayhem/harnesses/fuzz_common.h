// Shared setup for OvenMediaEngine fuzz harnesses.
#pragma once
#include <base/ovlibrary/ovlibrary.h>

#include <algorithm>
#include <map>
#include <memory>

// OME logs every malformed input at warning/error level; that is noise for a fuzzer. The level is
// set once in LLVMFuzzerInitialize and never changed by an input, so it is read-only per iteration.
static inline void OmeFuzzInitLogging()
{
	ov_log_set_level(OVLogLevelCritical);
}
