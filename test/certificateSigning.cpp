/* vi: set sw=4 ts=4: */

#include "main.h"
#include "lib/exception.h"
#include "lib/pki_x509.h"

namespace {
class CertificateSigningKey : public pki_evp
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

void test_main::certificateSigning()
{
	openDB();
	CertificateSigningKey issuer;
	pki_evp subject;
	issuer.generate(keyjob("RSA:2048"));
	subject.generate(keyjob("RSA:2048"));

	x509name ca, leaf;
	ca.addEntryByNid(NID_commonName, "issuer.xca.test");
	leaf.addEntryByNid(NID_commonName, "leaf.xca.test");
	pki_x509 cert;
	cert.setIssuer(ca);
	cert.setSubject(leaf);
	cert.setPubKey(&subject);
	cert.setSerial(a1int(1L));
	cert.setNotBefore(a1time::now(-60));
	cert.setNotAfter(a1time::now().addDays(1));
	const digest md(NID_sha256);

	// A signature made with the subject key must fail the issuer check.
	issuer.alternate = &subject;
	QVERIFY_EXCEPTION_THROWN(cert.sign(&issuer, md), errorEx);
	QCOMPARE(issuer.attempts, 1);
	QCOMPARE(X509_verify(cert.getCert(), subject.getPubKey()), 1);

	issuer.alternate = nullptr;
	cert.sign(&issuer, md);
	QCOMPARE(issuer.attempts, 2);
	QCOMPARE(X509_verify(cert.getCert(), issuer.getPubKey()), 1);
}
