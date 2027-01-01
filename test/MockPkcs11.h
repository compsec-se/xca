/* A separate PKCS#11 function table for each in-process test provider. */
#ifndef XCA_TEST_MOCKPKCS11_H
#define XCA_TEST_MOCKPKCS11_H

#include "lib/pkcs11_lib.h"

class MockPkcs11 final : public pkcs11_lib
{
	mutable CK_FUNCTION_LIST functions{};

public:
	MockPkcs11()
	{
		functions.version = { 2, 40 };
		functions.C_Initialize = [](void *) -> CK_RV { return CKR_OK; };
		functions.C_Finalize = functions.C_Initialize;
	}

	CK_FUNCTION_LIST *ptr() const override
	{
		return &functions;
	}
};

#endif
