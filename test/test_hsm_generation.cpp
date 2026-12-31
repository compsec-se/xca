/* Record key-generation templates without a physical token. */
#include <QTest>
#include <QLoggingCategory>
#include "mock_hsm.h"

char segv_data[1024];

class test_hsm_generation : public QObject
{
	Q_OBJECT
	pkcs11_lib module{MOCK_PKCS11};

private slots:
	void initTestCase()
	{
		is_gui_app = false;
		QLoggingCategory::setFilterRules("*.debug=false");
		QVERIFY(module.isLoaded());
		pkcs11::libraries.load(QString::fromUtf8(MOCK_PKCS11));
		QVERIFY(pkcs11::libraries.loaded());
		installMock(module.ptr());
		PwDialogCore::setGui(new Prompt);
	}

	void cleanupTestCase()
	{
		pkcs11::libraries.remove_libs();
		PwDialogCore::setGui(nullptr);
	}

	void generationTemplate_data()
	{
		QTest::addColumn<int>("profile");
		QTest::addColumn<bool>("otherModule");
		QTest::newRow("yubihsm-rsa") << int(Hsm) << false;
		QTest::newRow("same-model-other-module") << int(Hsm) << true;
		QTest::newRow("yubikey-piv-rsa") << int(Piv) << false;
		QTest::newRow("generic-rsa") << int(Generic) << false;
	}
	void generationTemplate()
	{
		QFETCH(int, profile);
		QFETCH(bool, otherModule);
		const bool hsm = profile == Hsm && !otherModule;
		device = {};
		trace = {};
		device.profile = Profile(profile);
		device.fault = otherModule ? WrongModule : None;
		device.expectedRw = true;
		device.expectedRole = profile == Piv || otherModule ? CKU_SO : CKU_USER;
		device.allowGenerate = true;
		pk11_attr_data id(CKA_ID, nativeId);
		{
			pkcs11 session;
			session.startSession(slotid(&module, primary), true);
			QVERIFY(session.tokenLoginForModification());
			if (hsm) {
				id = session.findUniqueHsmId();
				QCOMPARE(id.getData().size(), 2);
				QCOMPARE(trace.publicQueries, 1);
				QCOMPARE(trace.privateQueries, 1);
			} else {
				QCOMPARE(trace.publicQueries, 0);
			}
			const pk11_attr_data actual = session.generateKey("Mock signing key",
				CKM_RSA_PKCS_KEY_PAIR_GEN, 3072, NID_undef, id);
			QCOMPARE(actual.getData(), id.getData());
		}
		QVERIFY(!trace.invalid);
		QCOMPARE(trace.prompts, 1);
		QCOMPARE(trace.logins, 1);
		QCOMPARE(trace.generations, 1);
		QCOMPARE(trace.writes, 1);
		QCOMPARE(trace.generationMechanism, CK_MECHANISM_TYPE(CKM_RSA_PKCS_KEY_PAIR_GEN));
		QCOMPARE(trace.generatedPublic.value(CKA_ID), id.getData());
		QCOMPARE(trace.generatedPrivate.value(CKA_ID), id.getData());
		QCOMPARE(trace.generatedPublic.value(CKA_TOKEN), bytes(CK_BBOOL(CK_TRUE)));
		QCOMPARE(trace.generatedPrivate.value(CKA_TOKEN), bytes(CK_BBOOL(CK_TRUE)));
		QCOMPARE(trace.generatedPrivate.value(CKA_SENSITIVE), bytes(CK_BBOOL(CK_TRUE)));
		QCOMPARE(trace.generatedPublic.value(CKA_VERIFY), bytes(CK_BBOOL(CK_TRUE)));
		QCOMPARE(trace.generatedPrivate.value(CKA_SIGN), bytes(CK_BBOOL(CK_TRUE)));
		if (hsm) {
			QVERIFY(!trace.generatedPublic.contains(CKA_PRIVATE));
			QCOMPARE(trace.generatedPrivate.value(CKA_EXTRACTABLE), bytes(CK_BBOOL(CK_FALSE)));
			for (auto attr : {CKA_ENCRYPT, CKA_WRAP})
				QVERIFY(!trace.generatedPublic.contains(attr));
			for (auto attr : {CKA_DECRYPT, CKA_UNWRAP})
				QVERIFY(!trace.generatedPrivate.contains(attr));
		} else {
			QCOMPARE(trace.generatedPublic.value(CKA_PRIVATE), bytes(CK_BBOOL(CK_FALSE)));
			QCOMPARE(trace.generatedPublic.value(CKA_ENCRYPT), bytes(CK_BBOOL(CK_TRUE)));
			QCOMPARE(trace.generatedPublic.value(CKA_WRAP), bytes(CK_BBOOL(CK_TRUE)));
			QCOMPARE(trace.generatedPrivate.value(CKA_DECRYPT), bytes(CK_BBOOL(CK_TRUE)));
			QCOMPARE(trace.generatedPrivate.value(CKA_UNWRAP), bytes(CK_BBOOL(CK_TRUE)));
		}
		QCOMPARE(trace.closes, trace.opens);
		QVERIFY(device.sessions.isEmpty());
	}

	void rejectsUnsupportedHsmInputs_data()
	{
		QTest::addColumn<int>("mechanism");
		QTest::addColumn<QByteArray>("id");
		QTest::addColumn<QString>("label");
		QTest::newRow("ec") << int(CKM_EC_KEY_PAIR_GEN) << nativeId << QString("Mock key");
		QTest::newRow("long-id") << int(CKM_RSA_PKCS_KEY_PAIR_GEN) << longId << QString("Mock key");
		QTest::newRow("long-label") << int(CKM_RSA_PKCS_KEY_PAIR_GEN) << nativeId << QString(41, QChar('x'));
	}
	void rejectsUnsupportedHsmInputs()
	{
		QFETCH(int, mechanism);
		QFETCH(QByteArray, id);
		QFETCH(QString, label);
		device = {};
		trace = {};
		device.expectedRw = true;
		device.allowGenerate = true;
		bool rejected = false;
		{
			pkcs11 session;
			session.startSession(slotid(&module, primary), true);
			try {
				session.generateKey(label, mechanism, 3072, NID_undef,
					pk11_attr_data(CKA_ID, id));
			} catch (const errorEx &) {
				rejected = true;
			}
		}
		QVERIFY(rejected);
		QCOMPARE(trace.generations, 0);
		QCOMPARE(trace.writes, 0);
		QCOMPARE(trace.prompts, 0);
		QCOMPARE(trace.closes, trace.opens);
	}
	void idSelectionRequiresLogin()
	{
		device = {};
		trace = {};
		device.expectedRw = true;
		bool rejected = false;
		{
			pkcs11 session;
			session.startSession(slotid(&module, primary), true);
			try {
				session.findUniqueHsmId();
			} catch (const errorEx &) {
				rejected = true;
			}
		}
		QVERIFY(rejected);
		QCOMPARE(trace.publicQueries, 0);
		QCOMPARE(trace.privateQueries, 0);
		QCOMPARE(trace.prompts, 0);
		QCOMPARE(trace.writes, 0);
		QCOMPARE(trace.closes, trace.opens);
	}
	void generatedKeyBindsToReturnedObjects_data()
	{
		QTest::addColumn<bool>("verifyReported");
		QTest::newRow("verify-reported") << true;
		QTest::newRow("verify-not-reported") << false;
	}
	void generatedKeyBindsToReturnedObjects()
	{
		QFETCH(bool, verifyReported);
		const auto key = HsmKeys::generate(false);
		QVERIFY(key);
		device = {};
		trace = {};
		device.profile = Hsm;
		device.expectedRw = true;
		device.allowGenerate = true;
		device.generatedVerify = verifyReported;
		device.signingKey = key.data();
		keyjob task("RSA:3072");
		task.slot = slotid(&module, primary);
		pki_scard card("Generated HSM key");
		try {
			card.generate(task);
		} catch (const errorEx &err) {
			QFAIL(qPrintable(err.getString()));
		}
		QVERIFY(!trace.invalid);
		QCOMPARE(trace.generations, 1);
		QCOMPARE(trace.writes, 1);
		QCOMPARE(trace.prompts, 1);
		QCOMPARE(trace.loginRole, CK_USER_TYPE(CKU_USER));
		QCOMPARE(trace.publicQueries, 1);
		QCOMPARE(trace.privateQueries, 1);
		QVERIFY(trace.events.indexOf("login" + QString::number(trace.loginSession)) <
			trace.events.indexOf("public" + QString::number(trace.publicSession)));
		QCOMPARE(card.getId(), QString::fromLatin1(device.id.toHex()));
		QCOMPARE(device.publicAttrs.value(CKA_PRIVATE), bytes(CK_BBOOL(CK_TRUE)));
		QCOMPARE(card.getSerial(), QString("00000007"));
		QCOMPARE(EVP_PKEY_eq(card.getPubKey(), key.data()), 1);
		QCOMPARE(trace.closes, trace.opens);
		QVERIFY(device.sessions.isEmpty());

		// A later signing operation must use the persisted public key and ID.
		trace = {};
		device.expectedRw = false;
		EVP_PKEY *rawTokenKey = nullptr;
		try {
			rawTokenKey = card.decryptKey();
		} catch (const errorEx &err) {
			QFAIL(qPrintable(err.getString()));
		}
		QSharedPointer<EVP_PKEY> tokenKey(rawTokenKey, EVP_PKEY_free);
		QVERIFY(tokenKey && HsmKeys::verifyRequest(tokenKey.data(), card.getPubKey()));
		QCOMPARE(trace.signs, 1);
		tokenKey.clear();
		QCOMPARE(trace.closes, trace.opens);
	}

	void generatedKeyReadbackFailures_data()
	{
		QTest::addColumn<int>("fault");
		QTest::newRow("public-id") << int(GeneratedPublicId);
		QTest::newRow("private-id") << int(GeneratedPrivateId);
		QTest::newRow("public-handle") << int(GeneratedPublicHandle);
		QTest::newRow("private-handle") << int(GeneratedPrivateHandle);
		QTest::newRow("extractable") << int(GeneratedExtractable);
		QTest::newRow("sign-disabled") << int(GeneratedNoSign);
		QTest::newRow("provider-partial-failure") << int(GeneratedPartialFailure);
	}
	void generatedKeyReadbackFailures()
	{
		QFETCH(int, fault);
		const auto key = HsmKeys::generate(false);
		QVERIFY(key);
		device = {};
		trace = {};
		device.profile = Hsm;
		device.fault = Fault(fault);
		device.expectedRw = true;
		device.allowGenerate = true;
		device.signingKey = key.data();
		keyjob task("RSA:3072");
		task.slot = slotid(&module, primary);
		pki_scard card("Generated HSM key");
		QString failure;
		try {
			card.generate(task);
		} catch (const errorEx &err) {
			failure = err.getString();
		}
		QVERIFY(failure.contains("inspect the token", Qt::CaseInsensitive));
		QCOMPARE(trace.generations, 1);
		QCOMPARE(trace.writes, 1);
		QCOMPARE(trace.prompts, 1);
		QCOMPARE(trace.closes, trace.opens);
		QVERIFY(device.sessions.isEmpty());
	}

	void genericGenerationKeepsLegacyPath_data()
	{
		QTest::addColumn<bool>("otherModule");
		QTest::newRow("generic-token") << false;
		QTest::newRow("same-model-other-module") << true;
	}
	void genericGenerationKeepsLegacyPath()
	{
		QFETCH(bool, otherModule);
		const auto key = HsmKeys::generate(false);
		QVERIFY(key);
		device = {};
		trace = {};
		device.profile = otherModule ? Hsm : Generic;
		device.fault = otherModule ? WrongModule : None;
		device.expectedRole = otherModule ? CKU_SO : CKU_USER;
		device.hidePublic = device.strictFilters = false;
		device.expectedRw = true;
		device.allowGenerate = true;
		device.signingKey = key.data();
		keyjob task("RSA:3072");
		task.slot = slotid(&module, primary);
		pki_scard card("Generated generic key");
		try {
			card.generate(task);
		} catch (const errorEx &err) {
			QFAIL(qPrintable(err.getString()));
		}
		QCOMPARE(trace.generations, 1);
		QCOMPARE(trace.loginRole, device.expectedRole);
		QCOMPARE(trace.generatedPrivate.value(CKA_UNWRAP), bytes(CK_BBOOL(CK_TRUE)));
		QCOMPARE(trace.publicQueries, 2);
		QCOMPARE(trace.privateQueries, 0);
		QCOMPARE(card.getId(), QString::fromLatin1(device.id.toHex()));
		QCOMPARE(EVP_PKEY_eq(card.getPubKey(), key.data()), 1);
		QCOMPARE(trace.closes, trace.opens);
	}
};

QTEST_GUILESS_MAIN(test_hsm_generation)
#include "test_hsm_generation.moc"
