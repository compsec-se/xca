/* Ephemeral keys for the recording module. Only public attributes leave it. */
#pragma once

#include <QByteArray>
#include <QMap>
#include <QSharedPointer>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include "lib/opensc-pkcs11.h"

namespace HsmKeys {
inline QSharedPointer<EVP_PKEY> generate(bool ec)
{
	EVP_PKEY *key = ec ?
		EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1") :
		EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", size_t(3072));
	return QSharedPointer<EVP_PKEY>(key, EVP_PKEY_free);
}

inline QMap<CK_ATTRIBUTE_TYPE, QByteArray> attributes(EVP_PKEY *key)
{
	if (!key)
		return {};
	QMap<CK_ATTRIBUTE_TYPE, QByteArray> result;
	CK_KEY_TYPE type;
	if (EVP_PKEY_is_a(key, "RSA")) {
		type = CKK_RSA;
		for (auto attr : {CKA_MODULUS, CKA_PUBLIC_EXPONENT}) {
			const char *name = attr == CKA_MODULUS ?
				OSSL_PKEY_PARAM_RSA_N : OSSL_PKEY_PARAM_RSA_E;
			BIGNUM *value = nullptr;
			if (EVP_PKEY_get_bn_param(key, name, &value) != 1)
				return {};
			QSharedPointer<BIGNUM> owner(value, BN_free);
			QByteArray bytes(BN_num_bytes(value), '\0');
			if (bytes.isEmpty() || BN_bn2bin(value,
					reinterpret_cast<unsigned char *>(bytes.data())) != bytes.size())
				return {};
			result[attr] = bytes;
		}
	} else if (EVP_PKEY_is_a(key, "EC")) {
		type = CKK_EC;
		char group[80];
		unsigned char point[65];
		size_t len = 0;
		if (!EVP_PKEY_get_group_name(key, group, sizeof(group), &len) ||
			OBJ_txt2nid(group) != NID_X9_62_prime256v1 ||
			!EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
				point, sizeof(point), &len) || len != sizeof(point) || point[0] != 4)
			return {};
		// DER named-curve OID and OCTET STRING around the uncompressed point.
		result[CKA_EC_PARAMS] = QByteArray::fromHex("06082a8648ce3d030107");
		result[CKA_EC_POINT] = QByteArray::fromHex("0441") +
			QByteArray(reinterpret_cast<const char *>(point), sizeof(point));
	} else {
		return {};
	}
	result[CKA_KEY_TYPE] = QByteArray(reinterpret_cast<const char *>(&type), sizeof(type));
	return result;
}

inline CK_RV sign(EVP_PKEY *key, CK_BYTE_PTR data, CK_ULONG len,
		CK_BYTE_PTR signature, CK_ULONG_PTR size)
{
	if (!key || !data || !size)
		return CKR_ARGUMENTS_BAD;
	const bool ec = EVP_PKEY_is_a(key, "EC");
	const int maxSize = EVP_PKEY_get_size(key);
	if (maxSize <= 0 || (ec ? EVP_PKEY_get_bits(key) != 256 : !EVP_PKEY_is_a(key, "RSA")))
		return CKR_KEY_TYPE_INCONSISTENT;
	if (ec ? len != 32 : maxSize <= 11 || !len || len > CK_ULONG(maxSize - 11))
		return CKR_DATA_LEN_RANGE;
	const CK_ULONG required = ec ? 64 : CK_ULONG(maxSize);
	if (!signature || *size < required) {
		*size = required;
		return signature ? CKR_BUFFER_TOO_SMALL : CKR_OK;
	}
	QSharedPointer<EVP_PKEY_CTX> ctx(EVP_PKEY_CTX_new(key, nullptr), EVP_PKEY_CTX_free);
	if (!ctx || EVP_PKEY_sign_init(ctx.data()) <= 0 ||
		(!ec && EVP_PKEY_CTX_set_rsa_padding(ctx.data(), RSA_PKCS1_PADDING) <= 0))
		return CKR_FUNCTION_FAILED;
	// XCA supplies the DigestInfo for CKM_RSA_PKCS and a digest for CKM_ECDSA.
	QByteArray der(ec ? maxSize : 0, '\0');
	auto out = ec ? reinterpret_cast<unsigned char *>(der.data()) : signature;
	size_t written = maxSize;
	if (EVP_PKEY_sign(ctx.data(), out, &written, data, len) <= 0)
		return CKR_FUNCTION_FAILED;
	if (ec) {
		const unsigned char *p = out;
		QSharedPointer<ECDSA_SIG> pair(d2i_ECDSA_SIG(nullptr, &p, written), ECDSA_SIG_free);
		if (!pair || p != out + written ||
			BN_bn2binpad(ECDSA_SIG_get0_r(pair.data()), signature, 32) != 32 ||
			BN_bn2binpad(ECDSA_SIG_get0_s(pair.data()), signature + 32, 32) != 32)
			return CKR_FUNCTION_FAILED;
	} else if (written != required) {
		return CKR_FUNCTION_FAILED;
	}
	*size = required;
	return CKR_OK;
}

inline bool verifyRequest(EVP_PKEY *tokenKey, EVP_PKEY *expectedKey)
{
	QSharedPointer<X509_REQ> req(X509_REQ_new(), X509_REQ_free);
	QSharedPointer<X509_NAME> subject(X509_NAME_new(), X509_NAME_free);
	const unsigned char cn[] = "mock-hsm.xca.test";
	if (!req || !subject || !tokenKey || !expectedKey ||
		X509_REQ_set_version(req.data(), 0) != 1 ||
		X509_NAME_add_entry_by_txt(subject.data(), "CN", MBSTRING_ASC, cn, -1, -1, 0) != 1 ||
		X509_REQ_set_subject_name(req.data(), subject.data()) != 1 ||
		X509_REQ_set_pubkey(req.data(), expectedKey) != 1 ||
		X509_REQ_sign(req.data(), tokenKey, EVP_sha256()) <= 0)
		return false;
	EVP_PKEY *embedded = X509_REQ_get0_pubkey(req.data());
	return embedded && EVP_PKEY_eq(embedded, expectedKey) == 1 &&
		X509_REQ_verify(req.data(), expectedKey) == 1;
}
}
