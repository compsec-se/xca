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
		QTest::newRow("yubihsm-rsa") << int(Hsm);
		QTest::newRow("yubikey-piv-rsa") << int(Piv);
		QTest::newRow("generic-rsa") << int(Generic);
	}
	void generationTemplate()
	{
		QFETCH(int, profile);
		device = {};
		trace = {};
		device.profile = Profile(profile);
		device.expectedRw = true;
		device.expectedRole = profile == Piv ? CKU_SO : CKU_USER;
		device.allowGenerate = true;
		pk11_attr_data id(CKA_ID, nativeId);
		{
			pkcs11 session;
			session.startSession(slotid(&module, primary), true);
			QVERIFY(session.tokenLoginForModification());
			if (profile == Hsm) {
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
		if (profile == Hsm) {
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
};

QTEST_GUILESS_MAIN(test_hsm_generation)
#include "test_hsm_generation.moc"
