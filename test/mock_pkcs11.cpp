/* The test installs its recording functions through pkcs11_lib::ptr(). */
#define CRYPTOKI_EXPORTS
#include "lib/opensc-pkcs11.h"
#ifdef XCA_CLI_STATUS_MOCK
#include "mock_cli_status.h"
#endif

extern "C" CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR result)
{
	static CK_FUNCTION_LIST functions{};
	functions.version = { 2, 40 };
	functions.C_Initialize = [](void *) -> CK_RV { return CKR_OK; };
	functions.C_Finalize = functions.C_Initialize;
#ifdef XCA_CLI_STATUS_MOCK
	installCliMock(functions);
#endif
	*result = &functions;
	return CKR_OK;
}
