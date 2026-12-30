/* vi: set sw=4 ts=4: */

#include "main.h"
#include "lib/exception.h"
#include "lib/pki_x509req.h"

namespace {
class RequestSigningKey : public pki_evp
{
  public:
	enum { PublicOnly, Missing, Valid } mode = PublicOnly;
	const pki_evp *alternate = nullptr;
	mutable int attempts = 0;
	mutable int releases = 0;

	EVP_PKEY *decryptKey() const override
	{
		++attempts;
		if (mode == Missing)
			return nullptr;

		// Track the lifetime of the returned handle, not the stored key.
		static const int index = EVP_PKEY_get_ex_new_index(0, nullptr,
			nullptr, nullptr, [](void *, void *data, CRYPTO_EX_DATA *,
						int, long, void *) {
				if (data)
					++*static_cast<int *>(data);
			});
		EVP_PKEY *handle;
		if (mode == PublicOnly)
			handle = EVP_PKEY_dup(key);
		else if (alternate)
			handle = alternate->decryptKey();
		else
			handle = pki_evp::decryptKey();
		if (handle && (index < 0 ||
				!EVP_PKEY_set_ex_data(handle, index, &releases))) {
			EVP_PKEY_free(handle);
			return nullptr;
		}
		return handle;
	}
};
}

void test_main::csrSigning()
{
	openDB();
	RequestSigningKey signer;
	signer.generate(keyjob("RSA:2048"));
	x509name subject;
	subject.addEntryByNid(NID_commonName, "request.xca.test");
	const digest md(NID_sha256);

	pki_x509req failed;
	QVERIFY_EXCEPTION_THROWN(failed.createReq(&signer, subject, md, {}), errorEx);
	QCOMPARE(signer.attempts, 1);
	QCOMPARE(signer.releases, 1);

	signer.mode = RequestSigningKey::Missing;
	pki_x509req missing;
	try {
		missing.createReq(&signer, subject, md, {});
		QFAIL("Signing without a key must fail");
	} catch (const errorEx &e) {
		QVERIFY(!e.isEmpty());
	}
	QCOMPARE(signer.attempts, 2);
	QCOMPARE(signer.releases, 1);

	signer.mode = RequestSigningKey::Valid;
	pki_x509req valid;
	valid.createReq(&signer, subject, md, {});
	QCOMPARE(signer.attempts, 3);
	QCOMPARE(signer.releases, 2);
	QVERIFY(valid.verify());
}

void test_main::csrSignatureMismatch()
{
	openDB();
	RequestSigningKey signer;
	pki_evp other;
	signer.generate(keyjob("RSA:2048"));
	other.generate(keyjob("RSA:2048"));
	x509name subject;
	subject.addEntryByNid(NID_commonName, "request.xca.test");
	const digest md(NID_sha256);

	// A provider can return a valid signature made with the wrong key.
	signer.mode = RequestSigningKey::Valid;
	signer.alternate = &other;
	pki_x509req rejected;
	QVERIFY_EXCEPTION_THROWN(rejected.createReq(&signer, subject, md, {}), errorEx);
	QCOMPARE(signer.attempts, 1);
	QCOMPARE(signer.releases, 1);
	QCOMPARE(X509_REQ_verify(rejected.getReq(), other.getPubKey()), 1);
	QVERIFY(!rejected.verify());

	signer.alternate = nullptr;
	pki_x509req valid;
	valid.createReq(&signer, subject, md, {});
	QCOMPARE(signer.attempts, 2);
	QCOMPARE(signer.releases, 2);
	QVERIFY(valid.verify());
}
