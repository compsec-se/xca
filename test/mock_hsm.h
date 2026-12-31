/* Recording PKCS#11 profile for existing signing keys. No device I/O. */
#pragma once

#include <QSet>
#include <QStringList>
#include <cstring>
#include "lib/PwDialogCore.h"
#include "lib/XcaWarningCore.h"
#include "lib/pki_scard.h"
#include "mock_hsm_keys.h"

namespace {
constexpr CK_SLOT_ID primary = 7, spare = 4;
constexpr CK_OBJECT_HANDLE pub = 31, priv = 32;
const QByteArray credential("1101mock-only");
const QByteArray nativeId = QByteArray::fromHex("0005");
const QByteArray longId = QByteArray::fromHex("00ab0005ff010002");
const QByteArray manufacturer("Yubico (www.yubico.com)");
using Attributes = QMap<CK_ATTRIBUTE_TYPE, QByteArray>;

template<typename T> QByteArray bytes(T value)
{
	return QByteArray(reinterpret_cast<const char *>(&value), sizeof(value));
}

template<size_t N> void padded(CK_BYTE (&field)[N], const QByteArray &value)
{
	memset(field, ' ', N);
	memcpy(field, value.constData(), qMin(N, size_t(value.size())));
}

enum Profile { Hsm, Piv, Generic, UnknownYubico };
enum Fault {
	None, Cancel, BadPin, MissingPublic, DuplicatePublic, WrongPublic,
	PublicId, MissingPrivate, DuplicatePrivate, PrivateId, PrivateType,
	PrivateClass, PrivateKey, PublicRead, PrivateRead, InitError, FindError,
	FinalError, Denied, SignError, WrongSerial, Ambiguous, Swapped,
	WrongModel, WrongVendor, WrongModule, MissingSerial, Removed, CorruptSignature,
	GeneratedPublicId, GeneratedPrivateId, GeneratedPublicHandle,
	GeneratedPrivateHandle, GeneratedExtractable, GeneratedNoSign,
	GeneratedPartialFailure
};

struct Session {
	CK_SLOT_ID slot;
	bool finding = false, signing = false, privateQuery = false;
	QList<CK_OBJECT_HANDLE> results;
};

struct Trace {
	int opens = 0, closes = 0, prompts = 0, questions = 0;
	int logins = 0, logouts = 0, starts = 0, finals = 0, writes = 0;
	int hidden = 0, unsupported = 0, publicQueries = 0, privateQueries = 0;
	int signInit = 0, signs = 0, injected = 0;
	int generations = 0;
	CK_MECHANISM_TYPE generationMechanism = 0;
	Attributes generatedPublic, generatedPrivate;
	bool invalid = false, exactIds = true, narrow = true;
	CK_SLOT_ID loginSlot = 0, signSlot = 0;
	CK_USER_TYPE loginRole = CKU_USER;
	CK_SESSION_HANDLE loginSession = 0, publicSession = 0, privateSession = 0, signSession = 0;
	QSet<CK_ATTRIBUTE_TYPE> publicReads, privateReads, filters;
	QStringList events;
} trace;

struct Device {
	Profile profile = Hsm;
	CK_USER_TYPE expectedRole = CKU_USER;
	bool expectedRw = false;
	bool allowGenerate = false;
	bool generatedVerify = true;
	Fault fault = None;
	bool hidePublic = true, strictFilters = true, ec = false;
	CK_SESSION_HANDLE next = 100;
	QList<CK_SLOT_ID> readers{primary};
	QMap<CK_SLOT_ID, QByteArray> serialOverrides;
	QMap<CK_SESSION_HANDLE, Session> sessions;
	QSet<CK_SLOT_ID> loggedIn;
	Attributes publicAttrs, privateAttrs;
	QByteArray id;
	EVP_PKEY *signingKey = nullptr;

	bool authenticated(CK_SESSION_HANDLE h) const
	{
		return sessions.contains(h) && loggedIn.contains(sessions.value(h).slot);
	}
	CK_RV inject(CK_RV rv = CKR_DEVICE_ERROR)
	{
		trace.injected++;
		return rv;
	}
} device;

class Prompt : public PwDialogUI_i
{
	open_result execute(pass_info *info, Passwd *out, bool write, bool) override
	{
		pass_info pin({}, {});
		pin.setPin();
		trace.invalid |= write || pin.getType() != info->getType();
		trace.events << "prompt";
		if (++trace.prompts > 1 || device.fault == Cancel)
			return pw_cancel;
		*out = credential;
		return pw_ok;
	}
};

class NoRetry : public xcaWarningCore
{
	bool okcancel(const QString &) override
	{
		trace.events << "insert?";
		trace.questions++;
		return false;
	}
	bool yesno(const QString &) override
	{
		trace.invalid = true;
		return false;
	}
};

CK_RV tokenInfo(CK_SLOT_ID slot, CK_TOKEN_INFO *info)
{
	if (!device.readers.contains(slot))
		return CKR_TOKEN_NOT_PRESENT;
	*info = {};
	bool hsm = device.profile == Hsm;
	QByteArray model = hsm ? "YubiHSM" : device.profile == Piv ? "YubiKey YK5" : "Other";
	padded(info->label, model);
	padded(info->model, device.fault == WrongModel ? QByteArray("YubiKey YK5") : model);
	padded(info->manufacturerID, device.profile == Generic || device.fault == WrongVendor ?
			QByteArray("Mock vendor") : manufacturer);
	bool other = (slot == spare && device.fault != Ambiguous) ||
		device.fault == WrongSerial || (device.fault == Swapped && trace.opens);
	const QByteArray serial = device.serialOverrides.value(slot,
		device.fault == MissingSerial ? "" : other ? "00000042" : "00000007");
	padded(info->serialNumber, serial);
	info->flags = CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED;
	info->ulMinPinLen = 4;
	info->ulMaxPinLen = 64;
	return CKR_OK;
}

CK_RV findInit(CK_SESSION_HANDLE h, CK_ATTRIBUTE_PTR attrs, CK_ULONG count)
{
	if (!device.sessions.contains(h))
		return CKR_SESSION_HANDLE_INVALID;
	Session &s = device.sessions[h];
	if (s.finding || s.signing)
		return CKR_OPERATION_ACTIVE;
	Attributes query;
	for (CK_ULONG i = 0; i < count; ++i) {
		const auto &a = attrs[i];
		trace.invalid |= query.contains(a.type);
		query[a.type] = QByteArray(static_cast<const char *>(a.pValue), a.ulValueLen);
	}
	s.privateQuery = query.value(CKA_CLASS) == bytes(CK_OBJECT_CLASS(CKO_PRIVATE_KEY));
	if (!s.privateQuery && query.value(CKA_CLASS) != bytes(CK_OBJECT_CLASS(CKO_PUBLIC_KEY)))
		return CKR_ATTRIBUTE_VALUE_INVALID;
	const bool secret = s.privateQuery;
	trace.events << (secret ? "private" : "public") + QString::number(h);
	trace.exactIds &= query.value(CKA_ID) == device.id && !device.id.isEmpty();
	const CK_KEY_TYPE type = device.ec ? CKK_EC : CKK_RSA;
	const bool extra = query.contains(CKA_MODULUS) || query.contains(CKA_PUBLIC_EXPONENT) ||
		query.contains(CKA_EC_PARAMS) || query.contains(CKA_EC_POINT);
	if (secret) {
		trace.privateQueries++;
		trace.privateSession = h;
		for (auto attr : query.keys())
			trace.filters.insert(attr);
		trace.narrow &= query.size() == 3 && query.value(CKA_KEY_TYPE) == bytes(type)
			&& query.contains(CKA_ID);
		if (device.fault == InitError)
			return device.inject();
	} else {
		trace.publicQueries++;
		trace.publicSession = h;
	}
	s.finding = true;
	trace.starts++;
	// Yubico 2.8.0 returns success with no objects in both cases.
	if (!device.authenticated(h) && (secret || device.hidePublic)) {
		trace.hidden++;
		return CKR_OK;
	}
	if (extra && device.strictFilters) {
		trace.unsupported++;
		return CKR_OK;
	}
	// The provider filters by metadata before choosing the public view.
	// RSA and EC both select the asymmetric object family.
	if ((!query.value(CKA_ID).isEmpty() && query.value(CKA_ID) != device.id) ||
		device.fault == (secret ? MissingPrivate : MissingPublic))
		return CKR_OK;
	if (device.profile != Hsm) {
		const auto &values = secret ? device.privateAttrs : device.publicAttrs;
		for (auto it = query.cbegin(); it != query.cend(); ++it)
			if (it.value() != values.value(it.key()))
				return CKR_OK;
	}
	s.results << (secret ? priv : pub);
	if (device.fault == (secret ? DuplicatePrivate : DuplicatePublic))
		s.results << (secret ? priv + 10 : pub + 10);
	return CKR_OK;
}

CK_RV readAttributes(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE object,
		CK_ATTRIBUTE_PTR attrs, CK_ULONG count)
{
	if (!device.sessions.contains(h))
		return CKR_SESSION_HANDLE_INVALID;
	bool secret = object == priv || object == priv + 10;
	if (!secret && object != pub && object != pub + 10)
		return CKR_OBJECT_HANDLE_INVALID;
	if ((secret || device.hidePublic) && !device.authenticated(h))
		return CKR_USER_NOT_LOGGED_IN;
	const auto &values = secret ? device.privateAttrs : device.publicAttrs;
	for (CK_ULONG i = 0; i < count; ++i) {
		auto &a = attrs[i];
		if (device.fault == (secret ? PrivateRead : PublicRead) && a.type == CKA_KEY_TYPE)
			return device.inject();
		if (!values.contains(a.type)) {
			a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
			return CKR_ATTRIBUTE_TYPE_INVALID;
		}
		const auto &data = values[a.type];
		if (a.pValue) {
			if (a.ulValueLen < CK_ULONG(data.size()))
				return CKR_BUFFER_TOO_SMALL;
			memcpy(a.pValue, data.constData(), data.size());
			(secret ? trace.privateReads : trace.publicReads).insert(a.type);
		}
		a.ulValueLen = data.size();
	}
	return CKR_OK;
}

void installMock(CK_FUNCTION_LIST *f)
{
	f->C_GetInfo = [](CK_INFO *info) -> CK_RV {
		*info = {};
		info->cryptokiVersion = {2, 40};
		info->libraryVersion = {2, 8};
		padded(info->manufacturerID, device.profile == Generic ? QByteArray("Mock vendor") : manufacturer);
		padded(info->libraryDescription, device.profile == Hsm && device.fault != WrongModule ?
			"YubiHSM PKCS#11 Library" : device.profile == Piv ?
			"PKCS#11 PIV Library (SP-800-73)" : "Mock PKCS#11 Library");
		return CKR_OK;
	};
	f->C_GetSlotList = [](CK_BBOOL present, CK_SLOT_ID_PTR ids, CK_ULONG_PTR count) -> CK_RV {
		trace.invalid |= !present;
		CK_ULONG capacity = *count;
		*count = device.readers.size();
		if (ids) {
			if (capacity < *count)
				return CKR_BUFFER_TOO_SMALL;
			for (CK_ULONG i = 0; i < *count; i++)
				ids[i] = device.readers.at(i);
		}
		return CKR_OK;
	};
	f->C_GetTokenInfo = tokenInfo;
	f->C_OpenSession = [](CK_SLOT_ID slot, CK_FLAGS flags, void *, CK_NOTIFY,
			CK_SESSION_HANDLE_PTR h) -> CK_RV {
		trace.invalid |= flags != (CKF_SERIAL_SESSION |
			(device.expectedRw ? CKF_RW_SESSION : 0)) || !device.readers.contains(slot);
		*h = ++device.next;
		device.sessions.insert(*h, Session{slot, false, false, false, {}});
		trace.opens++;
		trace.events << QString("open%1@%2").arg(*h).arg(slot);
		return CKR_OK;
	};
	f->C_CloseSession = [](CK_SESSION_HANDLE h) -> CK_RV {
		if (!device.sessions.contains(h)) {
			trace.invalid = true;
			return CKR_SESSION_HANDLE_INVALID;
		}
		auto slot = device.sessions.take(h).slot;
		trace.closes++;
		trace.events << "close" + QString::number(h);
		for (const Session &s : device.sessions)
			if (s.slot == slot)
				return CKR_OK;
		device.loggedIn.remove(slot);
		return CKR_OK;
	};
	f->C_GetSessionInfo = [](CK_SESSION_HANDLE h, CK_SESSION_INFO *info) -> CK_RV {
		if (!device.sessions.contains(h))
			return CKR_SESSION_HANDLE_INVALID;
		*info = {};
		info->slotID = device.sessions[h].slot;
		info->flags = CKF_SERIAL_SESSION;
		info->state = device.authenticated(h) ? CKS_RO_USER_FUNCTIONS : CKS_RO_PUBLIC_SESSION;
		return CKR_OK;
	};
	f->C_Login = [](CK_SESSION_HANDLE h, CK_USER_TYPE role, CK_UTF8CHAR_PTR pin,
			CK_ULONG size) -> CK_RV {
		trace.logins++;
		trace.loginSession = h;
		trace.events << "login" + QString::number(h);
		if (!device.sessions.contains(h))
			return CKR_SESSION_HANDLE_INVALID;
		trace.loginSlot = device.sessions[h].slot;
		trace.loginRole = role;
		trace.invalid |= role != device.expectedRole || !pin || size != CK_ULONG(credential.size())
			|| memcmp(pin, credential.constData(), size) != 0;
		if (device.fault == BadPin)
			return device.inject(CKR_PIN_INCORRECT);
		if (device.authenticated(h))
			return CKR_USER_ALREADY_LOGGED_IN;
		device.loggedIn.insert(trace.loginSlot);
		return CKR_OK;
	};
	f->C_Logout = [](CK_SESSION_HANDLE h) -> CK_RV {
		trace.logouts++;
		device.loggedIn.remove(device.sessions.value(h).slot);
		return CKR_OK;
	};
	f->C_GetAttributeValue = readAttributes;
	f->C_SeedRandom = [](CK_SESSION_HANDLE h, CK_BYTE_PTR, CK_ULONG) -> CK_RV {
		return device.authenticated(h) ? CKR_OK : CKR_USER_NOT_LOGGED_IN;
	};
	f->C_GenerateRandom = [](CK_SESSION_HANDLE h, CK_BYTE_PTR bytes,
			CK_ULONG size) -> CK_RV {
		if (!device.authenticated(h))
			return CKR_USER_NOT_LOGGED_IN;
		memset(bytes, 0x5a, size);
		return CKR_OK;
	};
	f->C_FindObjectsInit = findInit;
	f->C_FindObjects = [](CK_SESSION_HANDLE h, CK_OBJECT_HANDLE_PTR result,
			CK_ULONG max, CK_ULONG_PTR count) -> CK_RV {
		if (!device.sessions.contains(h) || !device.sessions[h].finding)
			return CKR_OPERATION_NOT_INITIALIZED;
		Session &s = device.sessions[h];
		if (s.privateQuery && device.fault == FindError)
			return device.inject();
		// Split duplicates across calls so checking the first batch is insufficient.
		*count = max && !s.results.isEmpty() ? 1 : 0;
		if (*count)
			*result = s.results.takeFirst();
		return CKR_OK;
	};
	f->C_FindObjectsFinal = [](CK_SESSION_HANDLE h) -> CK_RV {
		if (!device.sessions.contains(h) || !device.sessions[h].finding)
			return CKR_OPERATION_NOT_INITIALIZED;
		Session &s = device.sessions[h];
		s.results.clear();
		s.finding = false;
		trace.finals++;
		if (s.privateQuery && device.fault == FinalError)
			return device.inject();
		return CKR_OK;
	};
	f->C_SignInit = [](CK_SESSION_HANDLE h, CK_MECHANISM_PTR m, CK_OBJECT_HANDLE object) -> CK_RV {
		trace.signInit++;
		trace.signSession = h;
		trace.events << "sign-init" + QString::number(h);
		if (!device.authenticated(h))
			return CKR_USER_NOT_LOGGED_IN;
		Session &s = device.sessions[h];
		trace.signSlot = s.slot;
		if (!m || object != priv || m->mechanism != CK_MECHANISM_TYPE(
				device.ec ? CKM_ECDSA : CKM_RSA_PKCS)) {
			trace.invalid = true;
			return CKR_MECHANISM_INVALID;
		}
		if (!EVP_PKEY_is_a(device.signingKey, device.ec ? "EC" : "RSA"))
			return CKR_KEY_TYPE_INCONSISTENT;
		if (s.finding || s.signing)
			return CKR_OPERATION_ACTIVE;
		if (device.fault == Removed)
			return device.inject(CKR_DEVICE_REMOVED);
		if (device.fault == Denied)
			return device.inject(CKR_KEY_FUNCTION_NOT_PERMITTED);
		s.signing = true;
		return CKR_OK;
	};
	f->C_Sign = [](CK_SESSION_HANDLE h, CK_BYTE_PTR data, CK_ULONG len,
			CK_BYTE_PTR signature, CK_ULONG_PTR size) -> CK_RV {
		trace.signs++;
		trace.events << "sign" + QString::number(h);
		if (!device.authenticated(h) || !device.sessions[h].signing)
			return CKR_OPERATION_NOT_INITIALIZED;
		device.sessions[h].signing = false;
		if (device.fault == SignError)
			return device.inject();
		CK_RV rv = HsmKeys::sign(device.signingKey, data, len, signature, size);
		if (rv == CKR_OK && signature && *size && device.fault == CorruptSignature) {
			signature[0] ^= 1;
			trace.injected++;
		}
		return rv;
	};
	f->C_CreateObject = [](CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG,
			CK_OBJECT_HANDLE_PTR) -> CK_RV { trace.writes++; return CKR_FUNCTION_NOT_SUPPORTED; };
	f->C_DestroyObject = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE) -> CK_RV {
		trace.writes++; return CKR_FUNCTION_NOT_SUPPORTED;
	};
	f->C_SetAttributeValue = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE,
			CK_ATTRIBUTE_PTR, CK_ULONG) -> CK_RV { trace.writes++; return CKR_FUNCTION_NOT_SUPPORTED; };
	f->C_GenerateKeyPair = [](CK_SESSION_HANDLE h, CK_MECHANISM_PTR mechanism,
			CK_ATTRIBUTE_PTR publicAttrs, CK_ULONG publicCount,
			CK_ATTRIBUTE_PTR privateAttrs, CK_ULONG privateCount,
			CK_OBJECT_HANDLE_PTR publicObject, CK_OBJECT_HANDLE_PTR privateObject) -> CK_RV {
		trace.writes++;
		if (!device.allowGenerate)
			return CKR_FUNCTION_NOT_SUPPORTED;
		if (!device.authenticated(h))
			return CKR_USER_NOT_LOGGED_IN;
		trace.generations++;
		trace.generationMechanism = mechanism->mechanism;
		for (CK_ULONG i = 0; i < publicCount; ++i) {
			const auto &attr = publicAttrs[i];
			trace.invalid |= trace.generatedPublic.contains(attr.type);
			trace.generatedPublic[attr.type] = QByteArray(
				static_cast<const char *>(attr.pValue), attr.ulValueLen);
		}
		for (CK_ULONG i = 0; i < privateCount; ++i) {
			const auto &attr = privateAttrs[i];
			trace.invalid |= trace.generatedPrivate.contains(attr.type);
			trace.generatedPrivate[attr.type] = QByteArray(
				static_cast<const char *>(attr.pValue), attr.ulValueLen);
		}
		if (device.signingKey) {
			device.id = trace.generatedPublic.value(CKA_ID);
			device.publicAttrs = HsmKeys::attributes(device.signingKey);
			device.publicAttrs[CKA_CLASS] = bytes(CK_OBJECT_CLASS(CKO_PUBLIC_KEY));
			device.publicAttrs[CKA_PRIVATE] = bytes(CK_BBOOL(CK_TRUE));
			device.publicAttrs[CKA_ID] = device.fault == GeneratedPublicId ?
				QByteArray::fromHex("0005") : device.id;
			device.publicAttrs[CKA_LABEL] = trace.generatedPublic.value(CKA_LABEL);
			device.publicAttrs[CKA_VERIFY] = bytes(CK_BBOOL(device.generatedVerify));
			device.privateAttrs = device.publicAttrs;
			device.privateAttrs[CKA_CLASS] = bytes(CK_OBJECT_CLASS(CKO_PRIVATE_KEY));
			device.privateAttrs[CKA_ID] = device.fault == GeneratedPrivateId ?
				QByteArray::fromHex("0005") : device.id;
			device.privateAttrs[CKA_SIGN] = bytes(CK_BBOOL(device.fault != GeneratedNoSign));
			device.privateAttrs[CKA_SENSITIVE] = bytes(CK_BBOOL(CK_TRUE));
			device.privateAttrs[CKA_EXTRACTABLE] = bytes(CK_BBOOL(device.fault == GeneratedExtractable));
			device.privateAttrs[CKA_ALWAYS_AUTHENTICATE] = bytes(CK_BBOOL(CK_FALSE));
		}
		*publicObject = device.fault == GeneratedPublicHandle ? CK_INVALID_HANDLE : pub;
		*privateObject = device.fault == GeneratedPrivateHandle ? CK_INVALID_HANDLE : priv;
		if (device.fault == GeneratedPartialFailure)
			return device.inject(CKR_DEVICE_ERROR);
		return CKR_OK;
	};
}
}
