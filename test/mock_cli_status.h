/* Only the CLI test module uses these callbacks. Never record PIN or data bytes. */
#include <QByteArray>
#include <QFile>
#include <cstring>
#include <openssl/err.h>

namespace {
CK_OBJECT_HANDLE pending;

void recordCall(const char *event)
{
	if (qgetenv("XCA_TEST_SCENARIO").isEmpty())
		return;
	QFile trace("mock.trace");
	if (trace.open(QIODevice::WriteOnly | QIODevice::Append)) {
		trace.write(event);
		trace.write("\n");
	}
}

void installCliMock(CK_FUNCTION_LIST &f)
{
	f.C_Finalize = [](void *) -> CK_RV {
		recordCall("finalize");
		return CKR_OK;
	};
	f.C_GetSlotList = [](CK_BBOOL, CK_SLOT_ID_PTR ids, CK_ULONG_PTR count) -> CK_RV {
		recordCall("slots");
		if (qgetenv("XCA_TEST_SCENARIO") == "absent") {
			*count = 0;
			return CKR_OK;
		}
		CK_ULONG capacity = *count;
		*count = 1;
		if (ids && !capacity)
			return CKR_BUFFER_TOO_SMALL;
		if (ids)
			ids[0] = 1;
		return CKR_OK;
	};
	f.C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *info) -> CK_RV {
		*info = {};
		info->flags = CKF_LOGIN_REQUIRED;
		return CKR_OK;
	};
	f.C_OpenSession = [](CK_SLOT_ID, CK_FLAGS, void *, CK_NOTIFY,
				CK_SESSION_HANDLE_PTR handle) -> CK_RV {
		recordCall("open");
		*handle = 1;
		return CKR_OK;
	};
	f.C_CloseSession = [](CK_SESSION_HANDLE) -> CK_RV {
		// Observe the caller's error queue without consuming it.
		if (ERR_peek_error())
			recordCall("pending-error");
		recordCall("close");
		return CKR_OK;
	};
	f.C_GetSessionInfo = [](CK_SESSION_HANDLE, CK_SESSION_INFO *info) -> CK_RV {
		recordCall("state");
		*info = {};
		info->state = qgetenv("XCA_TEST_SCENARIO") == "sign" ?
				CKS_RO_USER_FUNCTIONS : CKS_RO_PUBLIC_SESSION;
		return CKR_OK;
	};
	f.C_GetAttributeValue = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE,
				CK_ATTRIBUTE_PTR attr, CK_ULONG count) -> CK_RV {
		if (count != 1)
			return CKR_ARGUMENTS_BAD;
		CK_KEY_TYPE rsa = CKK_RSA;
		QByteArray value;
		switch (attr->type) {
		case CKA_KEY_TYPE:
			value = QByteArray(reinterpret_cast<char *>(&rsa), sizeof(rsa));
			break;
		case CKA_ID: value = QByteArray(1, 5); break;
		case CKA_LABEL: value = "Mock key"; break;
		case CKA_PUBLIC_EXPONENT: value = QByteArray::fromHex("010001"); break;
		case CKA_MODULUS:
			value = QByteArray::fromHex(qgetenv("XCA_TEST_MODULUS"));
			if (value.isEmpty())
				return CKR_ATTRIBUTE_TYPE_INVALID;
			break;
		default: return CKR_ATTRIBUTE_TYPE_INVALID;
		}
		if (attr->pValue) {
			if (attr->ulValueLen < CK_ULONG(value.size()))
				return CKR_BUFFER_TOO_SMALL;
			memcpy(attr->pValue, value.constData(), value.size());
		}
		attr->ulValueLen = value.size();
		return CKR_OK;
	};
	f.C_FindObjectsInit = [](CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR attrs,
				CK_ULONG count) -> CK_RV {
		CK_OBJECT_CLASS cls = CKO_DATA;
		bool id = false;
		for (CK_ULONG i = 0; i < count; ++i) {
			if (attrs[i].type == CKA_ID && attrs[i].ulValueLen == 1)
				id = *static_cast<CK_BYTE *>(attrs[i].pValue) == 5;
			if (attrs[i].type == CKA_CLASS)
				cls = *static_cast<CK_OBJECT_CLASS *>(attrs[i].pValue);
		}
		pending = 0;
		if (id && cls == CKO_PUBLIC_KEY) {
			recordCall("public");
			pending = 1;
		} else if (id && cls == CKO_PRIVATE_KEY) {
			recordCall("private");
			pending = 2;
		}
		return CKR_OK;
	};
	f.C_FindObjects = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR objects,
				CK_ULONG max, CK_ULONG_PTR count) -> CK_RV {
		*count = pending && max ? 1 : 0;
		if (*count)
			objects[0] = pending;
		pending = 0;
		return CKR_OK;
	};
	f.C_FindObjectsFinal = [](CK_SESSION_HANDLE) -> CK_RV { return CKR_OK; };
	f.C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_ULONG) -> CK_RV {
		recordCall("login");
		return CKR_PIN_INCORRECT;
	};
	f.C_SignInit = [](CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) -> CK_RV {
		recordCall("sign-init");
		return CKR_OK;
	};
	f.C_Sign = [](CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) -> CK_RV {
		recordCall("sign");
		return CKR_DEVICE_ERROR;
	};
}
}
