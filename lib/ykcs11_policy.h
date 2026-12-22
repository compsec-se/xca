/* PIN and touch policy values used by the YKCS11 private-key template. */
#ifndef __XCA_YKCS11_POLICY_H
#define __XCA_YKCS11_POLICY_H

#include "opensc-pkcs11.h"

struct Ykcs11GenerationPolicy
{
	enum class Pin : CK_BYTE {
		DeviceDefault = 0,
		Once = 2,
		Always = 3,
	};
	enum class Touch : CK_BYTE {
		DeviceDefault = 0,
		Never = 1,
		Always = 2,
		Cached = 3,
	};

	Pin pin{Pin::DeviceDefault};
	Touch touch{Touch::DeviceDefault};

	bool explicitPolicy() const
	{
		return pin != Pin::DeviceDefault || touch != Touch::DeviceDefault;
	}
	bool valid() const
	{
		return (pin == Pin::DeviceDefault || pin == Pin::Once ||
			pin == Pin::Always) &&
			(touch == Touch::DeviceDefault || touch == Touch::Never ||
			 touch == Touch::Always || touch == Touch::Cached);
	}
	bool supportedByFirmware(CK_VERSION version) const
	{
		if (!explicitPolicy())
			return true;
		if (version.major < 4)
			return false;
		return touch != Touch::Cached || version.major > 4 ||
			version.minor >= 3;
	}
};

#endif
