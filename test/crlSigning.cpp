/* vi: set sw=4 ts=4: */

#include "main.h"
#include "lib/exception.h"
#include "lib/pki_crl.h"

namespace {
class CrlSigningKey : public pki_evp
{
  public:
	const pki_evp *alternate = nullptr;
	mutable int attempts = 0;

	EVP_PKEY *decryptKey() const override
	{
		++attempts;
		return alternate ? alternate->decryptKey() : pki_evp::decryptKey();
	}
};
}

void test_main::crlSigning()
{
	openDB();
	CrlSigningKey signer;
	pki_evp other;
	signer.generate(keyjob("RSA:2048"));
	other.generate(keyjob("RSA:2048"));

	x509name name;
	name.addEntryByNid(NID_commonName, "issuer.xca.test");
	pki_x509 issuer, alternate;
	issuer.setSubject(name);
	issuer.setPubKey(&signer);
	alternate.setSubject(name);
	alternate.setPubKey(&other);
	pki_crl list;
	list.createCrl("Test CRL", &issuer);
	list.setLastUpdate(a1time::now(-60));
	list.setNextUpdate(a1time::now().addDays(1));
	const digest md(NID_sha256);

	// A provider may sign successfully with the wrong private key.
	signer.alternate = &other;
	QVERIFY_EXCEPTION_THROWN(list.sign(&signer, md), errorEx);
	QCOMPARE(signer.attempts, 1);
	QVERIFY(list.verify(&alternate));
	QVERIFY(!list.verify(&issuer));

	signer.alternate = nullptr;
	list.sign(&signer, md);
	QCOMPARE(signer.attempts, 2);
	QVERIFY(list.verify(&issuer));
}
