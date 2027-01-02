// Error numbers of the protocol code, which has no <errno.h>. Functions return them negated.
#pragma once

enum bh_error {
	BH_E_NOENT = 2,
	BH_E_IO = 5,
	BH_E_AGAIN = 11,
	BH_E_EXIST = 17,
	BH_E_NODEV = 19,
	BH_E_INVAL = 22,
	BH_E_PIPE = 32,
	BH_E_PROTO = 71,
	BH_E_NOBUFS = 105,
	BH_E_TIMEDOUT = 110,
	BH_E_RFKILL = 132,
};
