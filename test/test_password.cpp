/* Check the boundaries between database, export and token credentials. */
#include <QFile>
#include <QTemporaryDir>
#include <QTest>
#include <cstring>
#include "lib/PwDialogCore.h"
#include "lib/XcaWarningCore.h"
#include "lib/database_model.h"
#include "lib/pki_multi.h"
#include "lib/pki_evp.h"
#include "lib/pkcs11.h"

char segv_data[1024];
int read_cmdline(int, char **, bool, pki_multi **);

namespace {
const QByteArray dbMarker("test-database");
const QByteArray exportMarker("test-export");
const QByteArray pinMarker("test-pin");

class Prompt : public PwDialogUI_i
{
public:
	int calls = 0;
	bool accept = false;
	open_result execute(pass_info *, Passwd *out, bool, bool) override
	{
		calls++;
		if (!accept)
			return pw_cancel;
		*out = pinMarker;
		return pw_ok;
	}
};

struct {
	int logins, sessions;
	bool pin;
	CK_USER_TYPE role;
} loginTrace;

void installMock(CK_FUNCTION_LIST *f)
{
	f->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *info) -> CK_RV {
		*info = {};
		info->flags = CKF_LOGIN_REQUIRED;
		return CKR_OK;
	};
	f->C_OpenSession = [](CK_SLOT_ID, CK_FLAGS, void *, CK_NOTIFY,
				CK_SESSION_HANDLE_PTR handle) -> CK_RV {
		*handle = 1;
		loginTrace.sessions++;
		return CKR_OK;
	};
	f->C_CloseSession = [](CK_SESSION_HANDLE) -> CK_RV {
		loginTrace.sessions--;
		return CKR_OK;
	};
	f->C_GetSessionInfo = [](CK_SESSION_HANDLE, CK_SESSION_INFO *info) -> CK_RV {
		*info = {};
		info->state = CKS_RW_PUBLIC_SESSION;
		return CKR_OK;
	};
	f->C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin,
			CK_ULONG size) -> CK_RV {
		loginTrace.logins++;
		loginTrace.role = user;
		loginTrace.pin = pin && size == CK_ULONG(pinMarker.size()) &&
			!memcmp(pin, pinMarker.constData(), size);
		return CKR_OK;
	};
}
}

class test_password : public QObject
{
	Q_OBJECT
	Prompt *prompt = nullptr;
	QTemporaryDir dir;

	void dispatch(QList<QByteArray> options, bool console = true)
	{
		options.prepend("--password=pass:" + dbMarker);
		if (console)
			options.prepend("--no-gui");
		options.prepend("xca");
		QVector<char *> args;
		for (auto &arg : options)
			args << arg.data();
		args << nullptr;
		pki_multi *items = nullptr;
		read_cmdline(options.size(), args.data(), console, &items);
		delete items;
	}

private slots:
	void initTestCase()
	{
		QVERIFY(dir.isValid());
		xcaWarning::setGui(new xcaWarningCore);
	}

	void init()
	{
		prompt = new Prompt;
		PwDialogCore::setGui(prompt);
		loginTrace = {};
	}

	void cleanup()
	{
		Database.close();
		PwDialogCore::cmdline_passwd.cleanse();
		PwDialogCore::setGui(nullptr);
	}

	void cleanupTestCase()
	{
		xcaWarning::setGui(nullptr);
	}

	void tokenLogin_data()
	{
		QTest::addColumn<bool>("so");
		QTest::addColumn<bool>("accept");
		QTest::newRow("user-cancel") << false << false;
		QTest::newRow("user-pin") << false << true;
		QTest::newRow("so-cancel") << true << false;
		QTest::newRow("so-pin") << true << true;
	}

	void tokenLogin()
	{
		QFETCH(bool, so);
		QFETCH(bool, accept);
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		PwDialogCore::cmdline_passwd = dbMarker;
		Passwd shared;
		shared = exportMarker;
		prompt->accept = accept;
		{
			PwDialogCore::ExportPassword batch(shared);
			pkcs11 session;
			session.startSession(slotid(&module, 1), true);
			QCOMPARE(!session.tokenLogin("mock", so).isNull(), accept);
		}
		QCOMPARE(prompt->calls, 1);
		QCOMPARE(loginTrace.sessions, 0);
		QCOMPARE(loginTrace.logins, accept ? 1 : 0);
		QCOMPARE(loginTrace.pin, accept);
		if (accept)
			QCOMPARE(loginTrace.role, CK_USER_TYPE(so ? CKU_SO : CKU_USER));
		QVERIFY(PwDialogCore::cmdline_passwd == dbMarker);
	}

#ifdef Q_OS_WIN32
	void noConsolePinHandler()
	{
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		PwDialogCore::cmdline_passwd = dbMarker;
		PwDialogCore::setGui(nullptr);
		try {
			pkcs11 session;
			session.startSession(slotid(&module, 1));
			session.tokenLogin("mock", false);
			QFAIL("Missing PIN handler did not abort login");
		} catch (enum open_result r) {
			QCOMPARE(r, pw_exit);
		}
		QCOMPARE(loginTrace.sessions, 0);
		QCOMPARE(loginTrace.logins, 0);
		QVERIFY(PwDialogCore::cmdline_passwd == dbMarker);
	}
#endif

	void separatePasswords()
	{
		pass_info info("test", "same prompt");
		Passwd shared, out;
		shared = exportMarker;
		PwDialogCore::cmdline_passwd = dbMarker;
		{
			PwDialogCore::ExportPassword batch(shared);
			char data[64]{};
			QCOMPARE(PwDialogCore::pwCallback(data, sizeof(data), 0, &info), 0);
			QCOMPARE(PwDialogCore::execute(&info, &out, true), pw_cancel);
			QCOMPARE(PwDialogCore::pwCallback(data, sizeof(data), 1, &info),
					int(exportMarker.size()));
			QVERIFY(!memcmp(data, exportMarker.constData(), exportMarker.size()));
			QCOMPARE(PwDialogCore::executeExport(&info, &out), pw_ok);
			QVERIFY(out == exportMarker);
			QCOMPARE(prompt->calls, 2);
		}
		QCOMPARE(PwDialogCore::executeExport(&info, &out), pw_cancel);
		QCOMPARE(PwDialogCore::executeDatabase(&info, &out), pw_ok);
		QVERIFY(out == dbMarker);
		QVERIFY(PwDialogCore::cmdline_passwd.isEmpty());
		QCOMPARE(PwDialogCore::executeDatabase(&info, &out), pw_cancel);
		QCOMPARE(prompt->calls, 4);
	}

	void unusedPassword()
	{
		dispatch({});
		QVERIFY(PwDialogCore::cmdline_passwd.isEmpty());
		QVERIFY(!database_model::open_without_password);
		QCOMPARE(prompt->calls, 0);
	}

	void softwareKey()
	{
		dispatch({"--database=" + dir.filePath("software.xdb").toUtf8()});
		QVERIFY(Database.isOpen());
		pki_evp key("test");
		key.generate(keyjob("RSA:2048"));
		pki_evp::passwd.cleanse();
		PwDialogCore::cmdline_passwd = dbMarker;
		QSharedPointer<EVP_PKEY> common(key.tryDecryptKey(), EVP_PKEY_free);
		QVERIFY(common);
		QVERIFY(PwDialogCore::cmdline_passwd.isEmpty());
		QCOMPARE(prompt->calls, 0);

		// A key with its own password must prompt for both writing and reading.
		pki_evp::passwd = dbMarker;
		PwDialogCore::cmdline_passwd = dbMarker;
		prompt->accept = true;
		key.setOwnPass(pki_key::ptPrivate);
		QCOMPARE(prompt->calls, 1);
		QSharedPointer<EVP_PKEY> separate(key.tryDecryptKey(), EVP_PKEY_free);
		QVERIFY(separate);
		QCOMPARE(prompt->calls, 2);
		QVERIFY(PwDialogCore::cmdline_passwd == dbMarker);
	}

	void failedOpen()
	{
		QFile file(dir.filePath("invalid.xdb"));
		QVERIFY(file.open(QIODevice::WriteOnly));
		QVERIFY(file.write("invalid database") > 0);
		file.close();
		try {
			dispatch({"--database=" + file.fileName().toUtf8()});
			QFAIL("Invalid database accepted");
		} catch (const errorEx &) {
		}
		QVERIFY(PwDialogCore::cmdline_passwd.isEmpty());
		QVERIFY(!database_model::open_without_password);
		QVERIFY(!Database.isOpen());
		QCOMPARE(prompt->calls, 0);
	}

	void deferredGuiOpen()
	{
		const auto path = dir.filePath("explicit.xdb");
		dispatch({"--database=" + path.toUtf8()});
		QVERIFY(Database.isOpen());
		Database.close();
		dispatch({}, false);
		QVERIFY(PwDialogCore::cmdline_passwd == dbMarker);
		Database.open(path);
		QVERIFY(pki_evp::validateDatabasePassword(pki_evp::passwd));
		QVERIFY(PwDialogCore::cmdline_passwd.isEmpty());
		QCOMPARE(prompt->calls, 0);
	}
};

QTEST_GUILESS_MAIN(test_password)
#include "test_password.moc"
