/* Exercise token key operations without a smart card or a real provider. */
#include <QApplication>
#include <QInputDialog>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <openssl/evp.h>

#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/pki_scard.h"
#include "lib/XcaWarningCore.h"
#include "PwDialogMock.h"

char segv_data[1024];

enum SlotChoice { AutomaticId, RejectSlot, Confirm9a, Confirm9c, Confirm82, Confirm95 };
Q_DECLARE_METATYPE(SlotChoice)

struct MockObject {
	CK_OBJECT_CLASS type;
	QByteArray id;
	CK_SLOT_ID slot = 1;
	bool token = true;
};

enum Scenario { Empty, Public, Private, Certificate, SessionCertificate,
	PrivateAfterLogin, ChangedWhileAuthorized, TokenChanged, TokenRemoved, LoginError,
	InitError, FindError, FinalError, ErrorAfterLogin };
Q_DECLARE_METATYPE(Scenario)

static struct {
	int sessions, loginChecks, login, generate, create;
	bool fixedIds, authorized;
	QByteArray publicId, privateId;
	Scenario scenario;
	QList<MockObject> objects;
	int matches, searches;
	bool active, checkId;
} calls;

static QByteArray keyId(CK_ATTRIBUTE_PTR attrs, CK_ULONG count)
{
	for (CK_ULONG i = 0; i < count; ++i)
		if (attrs[i].type == CKA_ID)
			return QByteArray(static_cast<const char *>(attrs[i].pValue),
						attrs[i].ulValueLen);
	return {};
}

static void installMock(CK_FUNCTION_LIST *f)
{
	f->C_GetInfo = [](CK_INFO *info) -> CK_RV {
		*info = {};
		return CKR_OK;
	};
	f->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *info) -> CK_RV {
		*info = {};
		if (calls.scenario == TokenRemoved && calls.login)
			return CKR_TOKEN_NOT_PRESENT;
		if (calls.scenario == TokenChanged && calls.login)
			info->serialNumber[0] = '2';
		if (!calls.fixedIds)
			return CKR_OK;
		qstrncpy((char *)info->manufacturerID, "Yubico (www.yubico.com)",
				sizeof(info->manufacturerID));
		qstrncpy((char *)info->model, "YubiKey YK5", sizeof(info->model));
		return CKR_OK;
	};
	f->C_OpenSession = [](CK_SLOT_ID slot, CK_FLAGS, void *, CK_NOTIFY,
				CK_SESSION_HANDLE *session) -> CK_RV {
		*session = slot;
		calls.sessions++;
		return CKR_OK;
	};
	f->C_CloseSession = [](CK_SESSION_HANDLE) -> CK_RV {
		calls.sessions--;
		calls.active = false;
		return CKR_OK;
	};
	f->C_SeedRandom = [](CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) -> CK_RV {
		return CKR_RANDOM_SEED_NOT_SUPPORTED;
	};
	f->C_GenerateRandom = [](CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) -> CK_RV {
		return CKR_RANDOM_NO_RNG;
	};
	f->C_GetSessionInfo = [](CK_SESSION_HANDLE, CK_SESSION_INFO *info) -> CK_RV {
		calls.loginChecks++;
		*info = {};
		info->state = CKS_RW_PUBLIC_SESSION;
		if (calls.authorized)
			info->state = calls.fixedIds ? CKS_RW_SO_FUNCTIONS : CKS_RW_USER_FUNCTIONS;
		if (calls.scenario == ChangedWhileAuthorized)
			calls.objects.append(MockObject{CKO_PUBLIC_KEY, QByteArray(1, 5)});
		return CKR_OK;
	};
	f->C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_ULONG) -> CK_RV {
		calls.login++;
		if (calls.scenario == LoginError)
			return CKR_FUNCTION_FAILED;
		calls.authorized = true;
		if (calls.scenario == PrivateAfterLogin)
			calls.objects.append(MockObject{CKO_PRIVATE_KEY, QByteArray(1, 5)});
		return CKR_OK;
	};
	f->C_FindObjectsInit = [](CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR attrs,
				CK_ULONG count) -> CK_RV {
		if (calls.active)
			return CKR_OPERATION_ACTIVE;
		const QByteArray id = keyId(attrs, count);
		calls.checkId = !id.isEmpty();
		if (calls.checkId) {
			calls.searches++;
			if (calls.scenario == InitError ||
			    (calls.scenario == ErrorAfterLogin && calls.login))
				return CKR_DEVICE_ERROR;
		}
		calls.active = true;
		calls.matches = 0;
		for (const auto &obj : calls.objects) {
			if (obj.slot != session || obj.id != id)
				continue;
			bool match = true;
			for (CK_ULONG i = 0; i < count; ++i) {
				if (attrs[i].type == CKA_CLASS)
					match &= obj.type == *static_cast<CK_OBJECT_CLASS *>(attrs[i].pValue);
				if (attrs[i].type == CKA_TOKEN)
					match &= obj.token == *static_cast<CK_BBOOL *>(attrs[i].pValue);
			}
			if (match)
				calls.matches++;
		}
		return CKR_OK;
	};
	f->C_FindObjects = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR objects,
				CK_ULONG max, CK_ULONG_PTR count) -> CK_RV {
		if (!calls.active)
			return CKR_OPERATION_NOT_INITIALIZED;
		if (calls.checkId && calls.scenario == FindError)
			return CKR_DEVICE_ERROR;
		*count = 0;
		while (calls.matches && *count < max)
			objects[(*count)++] = calls.matches--;
		return CKR_OK;
	};
	f->C_FindObjectsFinal = [](CK_SESSION_HANDLE) -> CK_RV {
		calls.active = false;
		return calls.checkId && calls.scenario == FinalError ?
			CKR_DEVICE_ERROR : CKR_OK;
	};
	f->C_CreateObject = [](CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR attrs,
				CK_ULONG count, CK_OBJECT_HANDLE_PTR handle) -> CK_RV {
		calls.create++;
		if (calls.create == 1) {
			calls.publicId = keyId(attrs, count);
			*handle = 1;
			return CKR_OK;
		}
		calls.privateId = keyId(attrs, count);
		return CKR_FUNCTION_FAILED;
	};
	f->C_GenerateKeyPair = [](CK_SESSION_HANDLE, CK_MECHANISM_PTR,
				CK_ATTRIBUTE_PTR pub, CK_ULONG nPub,
				CK_ATTRIBUTE_PTR priv, CK_ULONG nPriv,
				CK_OBJECT_HANDLE_PTR, CK_OBJECT_HANDLE_PTR) -> CK_RV {
		calls.generate++;
		calls.publicId = keyId(pub, nPub);
		calls.privateId = keyId(priv, nPriv);
		return CKR_FUNCTION_FAILED;
	};
}

class Notifications : public xcaWarningCore
{
public:
	QStringList errors, notices;
	void error(const QString &msg) override { errors << msg; }
	void information(const QString &msg) override { notices << msg; }
	void warning(const QString &msg) override { notices << msg; }
};

class CopyFixture : public pki_scard
{
public:
	CopyFixture() : pki_scard("copy")
	{
		/* store_token reads the RSA parameters from the member key. */
		EVP_PKEY_free(key);
		key = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", size_t(2048));
	}
};

class test_token : public QObject
{
	Q_OBJECT
	QTemporaryDir dir;
	PwDialogMock *passwords = new PwDialogMock;
	Notifications *messages = new Notifications;

	static void chooseSlot(QObject *observer, const QString &label, bool reject,
				bool &shown, Scenario scenario = Empty)
	{
		QTimer::singleShot(0, observer, [label, reject, &shown, scenario]() {
			auto *dlg = qobject_cast<QInputDialog *>(QApplication::activeModalWidget());
			if (!dlg)
				return;
			const auto item = dlg->comboBoxItems().filter(label).value(0);
			dlg->setTextValue(item);
			shown = !item.isEmpty() && dlg->textValue() == item;
			// Inject failures only after the selector has populated its list.
			calls.scenario = scenario;
			if (reject || !shown)
				dlg->reject();
			else
				dlg->accept();
		});
	}

private slots:
	void initTestCase()
	{
		QVERIFY(dir.isValid());
		xcaWarning::setGui(messages);
		PwDialogCore::setGui(passwords);
		passwords->setExpectations({new pw_expect("", pw_ok)});
		Database.open(dir.filePath("test.xdb"));
		QVERIFY(Database.isOpen());
	}

	void cleanupTestCase()
	{
		Database.close();
		PwDialogCore::setGui(nullptr);
		xcaWarning::setGui(nullptr);
	}

	void operation_data()
	{
		QTest::addColumn<bool>("copy");
		QTest::addColumn<bool>("authorized");
		QTest::addColumn<SlotChoice>("choice");
		QTest::newRow("cancel-slot") << false << false << RejectSlot;
		QTest::newRow("cancel-slot-so") << false << true << RejectSlot;
		QTest::newRow("cancel-login") << false << false << Confirm82;
		QTest::newRow("auto-id-cancel-login") << false << false << AutomaticId;
		QTest::newRow("copy-cancel-slot") << true << false << RejectSlot;
		QTest::newRow("copy-cancel-slot-so") << true << true << RejectSlot;
		QTest::newRow("copy-cancel-login") << true << false << Confirm82;
		QTest::newRow("copy-auto-id-cancel-login") << true << false << AutomaticId;
		QTest::newRow("confirm-9a") << false << true << Confirm9a;
		QTest::newRow("confirm-9c") << false << true << Confirm9c;
		QTest::newRow("confirm-82") << false << true << Confirm82;
		QTest::newRow("confirm-95") << false << true << Confirm95;
		QTest::newRow("confirm-auto") << false << true << AutomaticId;
	}

	void operation()
	{
		QFETCH(bool, copy);
		QFETCH(bool, authorized);
		QFETCH(SlotChoice, choice);
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		calls = {};
		calls.authorized = authorized;
		calls.fixedIds = choice != AutomaticId;
		messages->errors.clear();
		messages->notices.clear();
		passwords->setExpectations({new pw_expect("", pw_cancel)});
		keyjob job("RSA:3072");
		job.slot = slotid(&module, 1);
		db_key *keys = Database.model<db_key>();
		int done = 0;
		QObject observer;
		connect(keys, &db_key::keyDone, &observer, [&done]() { done++; });
		bool shown = false;
		// Highlight a non-default slot before rejecting the dialog.
		QString label = "82:";
		int id = 5;
		switch (choice) {
		case Confirm9a: label = "9a:"; id = 1; break;
		case Confirm9c: label = "9c:"; id = 2; break;
		case Confirm95: label = "95:"; id = 24; break;
		default: break;
		}
		chooseSlot(&observer, label, choice == RejectSlot, shown);
		if (copy) {
			CopyFixture card;
			QVERIFY(card.getPubKey());
			try {
				card.store_token(job.slot, card.getPubKey());
				QFAIL("Cancelled copy returned successfully");
			} catch (const errorEx &err) {
				QVERIFY(err.isEmpty());
			}
		} else {
			QVERIFY(!keys->newKey(job, "test"));
		}
		QCOMPARE(shown, calls.fixedIds);
		QCOMPARE(calls.sessions, 0);
		QCOMPARE(calls.loginChecks, int(choice != RejectSlot));
		QCOMPARE(passwords->expect_idx, int(choice != RejectSlot && !authorized));
		QCOMPARE(calls.login, 0);
		if (!calls.fixedIds)
			QCOMPARE(calls.searches, 1); // findUniqueID only
		QCOMPARE(calls.create, 0);
		QCOMPARE(done, 0);
		QVERIFY(keys->getAllKeys().isEmpty());
		QVERIFY(messages->notices.isEmpty());
		if (choice != RejectSlot && authorized) {
			QCOMPARE(calls.generate, 1);
			if (calls.fixedIds)
				QCOMPARE(calls.publicId, QByteArray(1, id));
			else
				QVERIFY(!calls.publicId.isEmpty());
			QCOMPARE(calls.privateId, calls.publicId);
			QVERIFY(messages->errors.join(" ").contains("C_GenerateKeyPair"));
		} else {
			QCOMPARE(calls.generate, 0);
			QVERIFY(messages->errors.isEmpty());
		}
	}

	void binaryId()
	{
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		calls = {};
		const pk11_attr_data id(CKA_ID, QByteArray::fromHex("0005"));
		calls.objects = {{CKO_PRIVATE_KEY, id.getData(), 2},
				{CKO_PUBLIC_KEY, QByteArray(1, 5), 1}};
		pkcs11 p11;
		p11.startSession(slotid(&module, 1), true);
		QVERIFY(p11.tokenInfo().fixed_ids().isEmpty());
		p11.checkFixedKeyId(id);
		p11.startSession(slotid(&module, 2), true);
		try {
			p11.checkFixedKeyId(id);
			QFAIL("Missed the exact ID on the second token");
		} catch (const errorEx &err) {
			QVERIFY(err.getString().contains("ID 0005"));
		}
	}

	void destination_data()
	{
		QTest::addColumn<bool>("copy");
		QTest::addColumn<Scenario>("scenario");
		QTest::addColumn<QString>("error");
		QTest::addColumn<bool>("login");
		for (bool copy : {false, true}) {
			auto row = [copy](const char *name, Scenario s, const char *error,
						bool login = false) {
				QByteArray tag = QByteArray(copy ? "copy-" : "generate-") + name;
				QTest::newRow(tag.constData()) << copy << s << QString(error) << login;
			};
			row("public", Public, "ID 05");
			row("private", Private, "ID 05");
			row("certificate", Certificate, "certificate with ID 05");
			row("session-cert", SessionCertificate, "session certificate");
			row("after-login", PrivateAfterLogin, "ID 05", true);
			row("authorized", ChangedWhileAuthorized, "ID 05");
			row("token-changed", TokenChanged, "token has changed", true);
			row("token-removed", TokenRemoved, "CKR_TOKEN_NOT_PRESENT", true);
			row("init-error", InitError, "C_FindObjectsInit");
			row("find-error", FindError, "'C_FindObjects'");
			row("final-error", FinalError, "C_FindObjectsFinal");
			row("after-login-error", ErrorAfterLogin, "C_FindObjectsInit", true);
			row("login-error", LoginError, "C_Login", true);
			row("available", Empty, copy ? "C_CreateObject" : "C_GenerateKeyPair", true);
		}
	}

	void destination()
	{
		QFETCH(bool, copy);
		QFETCH(Scenario, scenario);
		QFETCH(QString, error);
		QFETCH(bool, login);
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		calls = {};
		calls.fixedIds = true;
		calls.authorized = scenario == ChangedWhileAuthorized;
		const QByteArray id(1, 5);
		// Neither a different ID nor the same ID on another token conflicts.
		calls.objects = {{CKO_PUBLIC_KEY, QByteArray::fromHex("0005")},
				{CKO_PRIVATE_KEY, id, 2}};
		if (scenario == Public)
			calls.objects.append(MockObject{CKO_PUBLIC_KEY, id});
		if (scenario == Private)
			calls.objects.append(MockObject{CKO_PRIVATE_KEY, id});
		if (scenario == Certificate || scenario == SessionCertificate)
			calls.objects.append(MockObject{CKO_CERTIFICATE, id, 1, scenario == Certificate});
		messages->errors.clear();
		messages->notices.clear();
		passwords->setExpectations({new pw_expect("mock", pw_ok)});
		keyjob job("RSA:3072");
		job.slot = slotid(&module, 1);
		db_key *keys = Database.model<db_key>();
		int done = 0;
		QObject observer;
		connect(keys, &db_key::keyDone, &observer, [&done]() { done++; });
		bool shown = false;
		chooseSlot(&observer, "82:", false, shown, scenario);
		QString failure;
		if (copy) {
			CopyFixture card;
			QVERIFY(card.getPubKey());
			try {
				card.store_token(job.slot, card.getPubKey());
				QFAIL("Unexpected copy success");
			} catch (const errorEx &err) {
				failure = err.getString();
			}
		} else {
			QVERIFY(!keys->newKey(job, "test"));
			failure = messages->errors.join(" ");
		}
		QVERIFY(shown);
		QCOMPARE(calls.sessions, 0);
		QCOMPARE(calls.generate, int(!copy && scenario == Empty));
		QCOMPARE(calls.create, copy && scenario == Empty ? 2 : 0);
		QCOMPARE(calls.login, int(login));
		QCOMPARE(calls.loginChecks, int(login || scenario == ChangedWhileAuthorized));
		QCOMPARE(passwords->expect_idx, int(login));
		QVERIFY2(failure.contains(error), qPrintable(failure));
		QCOMPARE(done, 0);
		QVERIFY(keys->getAllKeys().isEmpty());
		QVERIFY(messages->notices.isEmpty());
		if (scenario == Empty) {
			QCOMPARE(calls.publicId, id);
			QCOMPARE(calls.privateId, id);
		}
	}
};

QTEST_MAIN(test_token)
#include "test_token.moc"
