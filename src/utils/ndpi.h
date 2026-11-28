#pragma once

#ifdef _WIN32
// ndpi_win32.h includes <intrin.h> from inside namespace ndpi and leaks a __builtin_popcount macro.
// Including it first keeps the intrinsics global, and the macro is dropped so other libraries (e.g. abseil) are unaffected.
#include <intrin.h>
#endif

namespace ndpi {
	extern "C" {
		#include "ndpi/ndpi_main.h"
	}
}

#ifdef __builtin_popcount
#undef __builtin_popcount
#endif
