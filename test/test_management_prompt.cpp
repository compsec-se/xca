/* Check management credential guidance without a token or real secrets. */
#include <QApplication>
#include <QTest>
#include <cstring>

#include "lib/PwDialogCore.h"
#include "lib/pkcs11.h"

char segv_data[1024];

namespace {
enum Provider {
	Ykcs11,
	GenericToken,
	OtherYubicoLibrary,
	YubiHsm,
	InfoError,
	InfoMissing,
};

struct MockState {
	Provider provider = Ykcs11;
	QByteArray expected;
	CK_RV loginResult = CKR_OK;
	CK_STATE initialState = CKS_RW_PUBLIC_SESSION;
	bool protectedPath = false;
	bool bytesMatch = false;
	bool nullLogin = false;
	CK_USER_TYPE role = CKU_USER;
	int sessions = 0;
	int logins = 0;
	int logouts = 0;
} state;

void setField(CK_UTF8CHAR *field, size_t length, const char *text)
{
	memset(field, ' ', length);
	const size_t size = strlen(text);
	memcpy(field, text, size < length ? size : length);
}

class Prompt : public PwDialogUI_i
{
public:
	QString description;
	QByteArray supplied = "synthetic-pin";
	bool accept = true;
	int calls = 0;

	open_result execute(pass_info *info, Passwd *out, bool, bool) override
	{
		++calls;
		description = info->getDescription();
		if (!accept)
			return pw_cancel;
		*out = supplied;
		return pw_ok;
	}
};

void installMock(CK_FUNCTION_LIST *functions)
{
	functions->C_GetInfo = [](CK_INFO *info) -> CK_RV {
		if (state.provider == InfoError)
			return CKR_FUNCTION_FAILED;
		*info = {};
		const char *name = state.provider == GenericToken ?
			"Example vendor" : "Yubico (www.yubico.com)";
		const char *library = state.provider == Ykcs11 ?
			"PKCS#11 PIV Library (SP-800-73)" : "Other PKCS#11 library";
		setField(info->manufacturerID, sizeof(info->manufacturerID), name);
		setField(info->libraryDescription, sizeof(info->libraryDescription), library);
		return CKR_OK;
	};
	if (state.provider == InfoMissing)
		functions->C_GetInfo = nullptr;
	functions->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *info) -> CK_RV {
		*info = {};
		info->flags = state.protectedPath ? CKF_PROTECTED_AUTHENTICATION_PATH : 0;
		const char *name = state.provider == GenericToken ?
			"Example vendor" : "Yubico (www.yubico.com)";
		const char *model = state.provider == YubiHsm ? "YubiHSM 2" : "YubiKey YK5";
		setField(info->manufacturerID, sizeof(info->manufacturerID), name);
		setField(info->model, sizeof(info->model), model);
		setField(info->label, sizeof(info->label), "Mock PIV");
		return CKR_OK;
	};
	functions->C_OpenSession = [](CK_SLOT_ID, CK_FLAGS, void *, CK_NOTIFY,
			CK_SESSION_HANDLE_PTR handle) -> CK_RV {
		*handle = 1;
		++state.sessions;
		return CKR_OK;
	};
	functions->C_CloseSession = [](CK_SESSION_HANDLE) -> CK_RV {
		--state.sessions;
		return CKR_OK;
	};
	functions->C_GetSessionInfo = [](CK_SESSION_HANDLE, CK_SESSION_INFO *info) -> CK_RV {
		*info = {};
		info->state = state.initialState;
		return CKR_OK;
	};
	functions->C_Logout = [](CK_SESSION_HANDLE) -> CK_RV {
		++state.logouts;
		return CKR_OK;
	};
	functions->C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE role,
			CK_UTF8CHAR_PTR input, CK_ULONG length) -> CK_RV {
		++state.logins;
		state.role = role;
		state.nullLogin = input == nullptr && length == 0;
		state.bytesMatch = input && length == CK_ULONG(state.expected.size()) &&
			!memcmp(input, state.expected.constData(), length);
		return state.loginResult;
	};
}

QStringList messages;
void recordMessage(QtMsgType, const QMessageLogContext &, const QString &message)
{
	messages << message;
}
}

class test_management_prompt : public QObject
{
	Q_OBJECT
	Prompt *prompt = nullptr;

private slots:
	void init()
	{
		state = {};
		messages.clear();
		prompt = new Prompt;
		PwDialogCore::setGui(prompt);
	}

	void cleanup()
	{
		PwDialogCore::cmdline_passwd.cleanse();
		PwDialogCore::setGui(nullptr);
	}

	void modificationPrompt_data()
	{
		QTest::addColumn<int>("provider");
		QTest::addColumn<bool>("managementPrompt");
		QTest::addColumn<qulonglong>("role");
		QTest::newRow("ykcs11") << int(Ykcs11) << true << qulonglong(CKU_SO);
		QTest::newRow("generic-token") << int(GenericToken) << false << qulonglong(CKU_USER);
		QTest::newRow("other-yubico-library") << int(OtherYubicoLibrary) << false << qulonglong(CKU_SO);
		QTest::newRow("yubihsm") << int(YubiHsm) << false << qulonglong(CKU_SO);
		QTest::newRow("info-error") << int(InfoError) << false << qulonglong(CKU_SO);
		QTest::newRow("info-missing") << int(InfoMissing) << false << qulonglong(CKU_SO);
	}

	void modificationPrompt()
	{
		QFETCH(int, provider);
		QFETCH(bool, managementPrompt);
		QFETCH(qulonglong, role);
		state.provider = Provider(provider);
		state.expected = prompt->supplied;
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		{
			pkcs11 session;
			session.startSession(slotid(&module, 1), true);
			QVERIFY(session.tokenLoginForModification());
		}
		QCOMPARE(state.sessions, 0);
		QCOMPARE(state.logins, 1);
		QCOMPARE(state.role, CK_USER_TYPE(role));
		QVERIFY(state.bytesMatch);
		QCOMPARE(prompt->calls, 1);
		if (managementPrompt) {
			QVERIFY(prompt->description.contains("PIV Management Key"));
			QVERIFY(prompt->description.contains("PIV PIN"));
			QVERIFY(prompt->description.contains("Do not enter the PUK"));
			QVERIFY(prompt->description.contains("hexadecimal conversion checkbox unchecked"));
		} else {
			const QString expected = role == CKU_SO ?
				"Please enter the SO PIN (PUK) of the token Mock PIV" :
				"Please enter the PIN of the token Mock PIV";
			QCOMPARE(prompt->description, expected);
		}
	}

	void credentialBytes_data()
	{
		QTest::addColumn<QByteArray>("credential");
		QTest::newRow("aes128-hex") << QByteArray(32, 'a');
		QTest::newRow("aes192-hex") << QByteArray(48, 'b');
		QTest::newRow("aes256-hex") << QByteArray(64, 'c');
		QTest::newRow("pin-protected") << QByteArray("synthetic-pin");
	}

	void credentialBytes()
	{
		QFETCH(QByteArray, credential);
		prompt->supplied = credential;
		state.expected = credential;
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		{
			pkcs11 session;
			session.startSession(slotid(&module, 1), true);
			QVERIFY(session.tokenLoginForModification());
		}
		QCOMPARE(state.logins, 1);
		QCOMPARE(state.role, CK_USER_TYPE(CKU_SO));
		QVERIFY(state.bytesMatch);
		QVERIFY(prompt->description.contains("PIV Management Key"));
	}

	void ordinaryLoginPrompt()
	{
		state.expected = prompt->supplied;
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		{
			pkcs11 session;
			session.startSession(slotid(&module, 1), true);
			QVERIFY(!session.tokenLogin("Mock PIV", false).isNull());
		}
		QCOMPARE(prompt->description, QString("Please enter the PIN of the token Mock PIV"));
		QCOMPARE(state.role, CK_USER_TYPE(CKU_USER));
		QCOMPARE(state.logins, 1);
		QVERIFY(state.bytesMatch);
	}

	void directSoLoginKeepsGenericPrompt()
	{
		state.expected = prompt->supplied;
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		{
			pkcs11 session;
			session.startSession(slotid(&module, 1), true);
			QVERIFY(!session.tokenLogin("Mock PIV", true).isNull());
		}
		QCOMPARE(prompt->description,
			QString("Please enter the SO PIN (PUK) of the token Mock PIV"));
		QCOMPARE(state.role, CK_USER_TYPE(CKU_SO));
		QCOMPARE(state.logins, 1);
		QVERIFY(state.bytesMatch);
	}

	void cancelledOrRejected_data()
	{
		QTest::addColumn<bool>("accept");
		QTest::addColumn<qulonglong>("result");
		QTest::newRow("cancel") << false << qulonglong(CKR_OK);
		QTest::newRow("incorrect") << true << qulonglong(CKR_PIN_INCORRECT);
		QTest::newRow("unsupported") << true << qulonglong(CKR_FUNCTION_NOT_SUPPORTED);
	}

	void cancelledOrRejected()
	{
		QFETCH(bool, accept);
		QFETCH(qulonglong, result);
		prompt->accept = accept;
		state.expected = prompt->supplied;
		state.loginResult = CK_RV(result);
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		bool returned = false;
		bool failed = false;
		{
			pkcs11 session;
			session.startSession(slotid(&module, 1), true);
			try {
				returned = session.tokenLoginForModification();
			} catch (const errorEx &error) {
				failed = error.getString().contains("C_Login");
			}
		}
		QCOMPARE(returned, false);
		QCOMPARE(failed, accept);
		QCOMPARE(prompt->calls, 1);
		QCOMPARE(state.logins, accept ? 1 : 0);
		if (accept)
			QVERIFY(state.bytesMatch);
		QCOMPARE(state.sessions, 0);
	}

	void protectedAuthentication()
	{
		state.protectedPath = true;
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		{
			pkcs11 session;
			session.startSession(slotid(&module, 1), true);
			QVERIFY(session.tokenLoginForModification());
		}
		QCOMPARE(prompt->calls, 0);
		QCOMPARE(state.logins, 1);
		QCOMPARE(state.role, CK_USER_TYPE(CKU_SO));
		QVERIFY(state.nullLogin);
		QCOMPARE(state.sessions, 0);
	}

	void switchFromUserToManagement()
	{
		state.initialState = CKS_RW_USER_FUNCTIONS;
		state.expected = prompt->supplied;
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		{
			pkcs11 session;
			session.startSession(slotid(&module, 1), true);
			QVERIFY(session.tokenLoginForModification());
		}
		QCOMPARE(state.logouts, 1);
		QCOMPARE(state.logins, 1);
		QCOMPARE(state.role, CK_USER_TYPE(CKU_SO));
		QVERIFY(state.bytesMatch);
	}

	void credentialIsNotLogged()
	{
		prompt->supplied = "synthetic-secret-marker";
		state.expected = prompt->supplied;
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		bool accepted = false;
		const auto previous = qInstallMessageHandler(recordMessage);
		{
			pkcs11 session;
			session.startSession(slotid(&module, 1), true);
			accepted = session.tokenLoginForModification();
		}
		qInstallMessageHandler(previous);
		QVERIFY(accepted);
		QVERIFY(state.bytesMatch);
		QVERIFY(!messages.join('\n').contains("synthetic-secret-marker"));
	}
};

QTEST_MAIN(test_management_prompt)
#include "test_management_prompt.moc"
