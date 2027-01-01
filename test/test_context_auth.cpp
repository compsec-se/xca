/* Exercise per-operation PKCS#11 authentication without a physical token. */
#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <QTest>
#include <QStringList>
#include <cstring>
#include <memory>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include "lib/Passwd.h"
#include "lib/PwDialogCore.h"
#include "lib/func.h"
#include "lib/pass_info.h"
#include "lib/pkcs11.h"
#include "MockPkcs11.h"

char segv_data[1024];

namespace {
const QByteArray syntheticPin("mock-context-pin");
constexpr CK_OBJECT_HANDLE privateObject = 42;

enum class AttributeReply { Required, Ordinary, Missing, Malformed,
	Noncanonical, Failed };

struct Trace {
	AttributeReply attribute = AttributeReply::Required;
	CK_RV loginResult = CKR_OK;
	CK_RV decryptInitResult = CKR_OK;
	bool protectedPath = false;
	QStringList providerCalls;
	int attributeReads = 0;
	int contextLogins = 0;
	int ordinaryLogins = 0;
	int signatures = 0;
	int decryptions = 0;
	int sessions = 0;
	bool correctPin = true;
	bool correctObject = true;
	bool correctMechanism = true;
} trace;

class Prompt : public PwDialogUI_i
{
public:
	QList<open_result> answers;
	int calls = 0;
	bool pinPrompt = true;
	QStringList descriptions;

	open_result execute(pass_info *info, Passwd *out, bool, bool) override
	{
		pass_info expected({}, {});
		expected.setPin();
		pinPrompt &= info->getType() == expected.getType();
		descriptions << info->getDescription();
		const int index = calls++;
		const open_result result = answers.value(index, pw_cancel);
		if (result == pw_ok)
			*out = syntheticPin;
		return result;
	}
};

void installMock(CK_FUNCTION_LIST *f)
{
	f->C_OpenSession = [](CK_SLOT_ID, CK_FLAGS, void *, CK_NOTIFY,
			CK_SESSION_HANDLE_PTR handle) -> CK_RV {
		trace.providerCalls << "open";
		trace.sessions++;
		*handle = 7;
		return CKR_OK;
	};
	f->C_CloseSession = [](CK_SESSION_HANDLE) -> CK_RV {
		trace.providerCalls << "close";
		trace.sessions--;
		return CKR_OK;
	};
	f->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *info) -> CK_RV {
		trace.providerCalls << "token-info";
		*info = {};
		memcpy(info->label, "Mock token", sizeof("Mock token") - 1);
		if (trace.protectedPath)
			info->flags = CKF_PROTECTED_AUTHENTICATION_PATH;
		return CKR_OK;
	};
	f->C_GetAttributeValue = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE object,
			CK_ATTRIBUTE_PTR attr, CK_ULONG count) -> CK_RV {
		trace.providerCalls << "attribute";
		trace.attributeReads++;
		trace.correctObject &= object == privateObject;
		if (count != 1 || attr->type != CKA_ALWAYS_AUTHENTICATE)
			return CKR_ARGUMENTS_BAD;
		switch (trace.attribute) {
		case AttributeReply::Missing:
			*static_cast<CK_BBOOL *>(attr->pValue) = CK_TRUE;
			return CKR_ATTRIBUTE_TYPE_INVALID;
		case AttributeReply::Failed:
			return CKR_DEVICE_ERROR;
		case AttributeReply::Malformed:
			attr->ulValueLen = 2;
			return CKR_OK;
		case AttributeReply::Noncanonical:
			if (attr->pValue == nullptr || attr->ulValueLen < sizeof(CK_BBOOL))
				return CKR_BUFFER_TOO_SMALL;
			*static_cast<CK_BBOOL *>(attr->pValue) = 2;
			attr->ulValueLen = sizeof(CK_BBOOL);
			return CKR_OK;
		case AttributeReply::Required:
		case AttributeReply::Ordinary:
			if (attr->pValue == nullptr || attr->ulValueLen < sizeof(CK_BBOOL))
				return CKR_BUFFER_TOO_SMALL;
			*static_cast<CK_BBOOL *>(attr->pValue) =
				trace.attribute == AttributeReply::Required ? CK_TRUE : CK_FALSE;
			attr->ulValueLen = sizeof(CK_BBOOL);
			return CKR_OK;
		}
		return CKR_GENERAL_ERROR;
	};
	f->C_SignInit = [](CK_SESSION_HANDLE, CK_MECHANISM_PTR mechanism,
			CK_OBJECT_HANDLE object) -> CK_RV {
		trace.providerCalls << "sign-init";
		trace.correctObject &= object == privateObject;
		trace.correctMechanism &= mechanism && mechanism->mechanism == CKM_RSA_PKCS;
		return CKR_OK;
	};
	f->C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE role, CK_UTF8CHAR_PTR pin,
			CK_ULONG size) -> CK_RV {
		if (role == CKU_CONTEXT_SPECIFIC) {
			trace.providerCalls << "context-login";
			trace.contextLogins++;
		} else {
			trace.providerCalls << "ordinary-login";
			trace.ordinaryLogins++;
		}
		trace.correctPin &= trace.protectedPath ?
			(pin == nullptr && size == 0) :
			(pin && size == CK_ULONG(syntheticPin.size()) &&
				!memcmp(pin, syntheticPin.constData(), size));
		return trace.loginResult;
	};
	f->C_Sign = [](CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG,
			CK_BYTE_PTR signature, CK_ULONG_PTR size) -> CK_RV {
		trace.providerCalls << "sign";
		trace.signatures++;
		if (!signature || *size < 3)
			return CKR_BUFFER_TOO_SMALL;
		const unsigned char answer[] = {0x31, 0x32, 0x33};
		memcpy(signature, answer, sizeof(answer));
		*size = sizeof(answer);
		return CKR_OK;
	};
	f->C_DecryptInit = [](CK_SESSION_HANDLE, CK_MECHANISM_PTR mechanism,
			CK_OBJECT_HANDLE object) -> CK_RV {
		trace.providerCalls << "decrypt-init";
		trace.correctObject &= object == privateObject;
		trace.correctMechanism &= mechanism && mechanism->mechanism == CKM_RSA_PKCS;
		return trace.decryptInitResult;
	};
	f->C_Decrypt = [](CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG,
			CK_BYTE_PTR plaintext, CK_ULONG_PTR size) -> CK_RV {
		trace.providerCalls << "decrypt";
		trace.decryptions++;
		if (!plaintext || *size < 3)
			return CKR_BUFFER_TOO_SMALL;
		const unsigned char answer[] = {0x31, 0x32, 0x33};
		memcpy(plaintext, answer, sizeof(answer));
		*size = sizeof(answer);
		return CKR_OK;
	};
}

class TokenKey
{
	MockPkcs11 module;
	std::unique_ptr<pkcs11> owner;
	std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> publicKey{nullptr, EVP_PKEY_free};
	std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> privateKey{nullptr, EVP_PKEY_free};
	pkcs11 *signer = nullptr;

public:
	TokenKey()
	{
		if (!module.isLoaded())
			return;
		installMock(module.ptr());
		owner.reset(new pkcs11);
		owner->startSession(slotid(&module, 1));
		publicKey.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", size_t(2048)));
		if (!publicKey)
			return;
		signer = owner.get();
		privateKey.reset(owner->getPrivateKey(publicKey.get(), privateObject));
		if (privateKey)
			owner.release(); // The OpenSSL key owns the PKCS#11 session.
	}

	bool isValid() const { return bool(privateKey); }
	int sign()
	{
		const unsigned char data[] = {0x11, 0x22, 0x33};
		unsigned char signature[256]{};
		return signer->encrypt(sizeof(data), data, signature,
				sizeof(signature), CKM_RSA_PKCS);
	}
	int signThroughOpenSSL()
	{
		const unsigned char data[] = {0x11, 0x22, 0x33};
		unsigned char signature[256]{};
		RSA *rsa = const_cast<RSA *>(EVP_PKEY_get0_RSA(privateKey.get()));
		return RSA_private_encrypt(sizeof(data), data, signature,
				rsa, RSA_PKCS1_PADDING);
	}
	int decrypt()
	{
		const unsigned char ciphertext[256]{};
		unsigned char plaintext[256]{};
		return signer->decrypt(sizeof(ciphertext), ciphertext, plaintext,
				sizeof(plaintext), CKM_RSA_PKCS);
	}
	int decryptThroughOpenSSL()
	{
		const unsigned char ciphertext[256]{};
		unsigned char plaintext[256]{};
		RSA *rsa = const_cast<RSA *>(EVP_PKEY_get0_RSA(privateKey.get()));
		return RSA_private_decrypt(sizeof(ciphertext), ciphertext, plaintext,
				rsa, RSA_PKCS1_PADDING);
	}
};

void checkAdjacent(const QStringList &calls, const QString &first,
		const QString &second)
{
	for (int i = 0; i < calls.size(); ++i)
		if (calls.at(i) == first)
			QCOMPARE(calls.value(i + 1), second);
}
}

class test_context_auth : public QObject
{
	Q_OBJECT
	Prompt *prompt = nullptr;

private slots:
	void init()
	{
		trace = {};
		is_gui_app = false;
		prompt = new Prompt;
		PwDialogCore::setGui(prompt);
		PwDialogCore::cmdline_passwd.cleanse();
	}

	void cleanup()
	{
		is_gui_app = false;
		PwDialogCore::cmdline_passwd.cleanse();
		PwDialogCore::setGui(nullptr);
	}

	void authenticatesEachSignature()
	{
		prompt->answers = {pw_ok, pw_ok};
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.sign(), 3);
			QCOMPARE(key.sign(), 3);
		}
		QCOMPARE(trace.attributeReads, 2);
		QCOMPARE(trace.contextLogins, 2);
		QCOMPARE(trace.ordinaryLogins, 0);
		QCOMPARE(trace.signatures, 2);
		QCOMPARE(prompt->calls, 2);
		QVERIFY(prompt->pinPrompt);
		QVERIFY(trace.correctPin);
		QVERIFY(trace.correctObject);
		QVERIFY(trace.correctMechanism);
		QCOMPARE(trace.sessions, 0);
		checkAdjacent(trace.providerCalls, "sign-init", "context-login");
		checkAdjacent(trace.providerCalls, "context-login", "sign");
		for (const QString &description : prompt->descriptions)
			QVERIFY(description.contains("Mock token"));
	}

	void opensslPrivateKeyUsesTheSameAuthentication()
	{
		prompt->answers = {pw_ok};
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.signThroughOpenSSL(), 3);
		}
		QCOMPARE(trace.attributeReads, 1);
		QCOMPARE(trace.contextLogins, 1);
		QCOMPARE(trace.signatures, 1);
		QCOMPARE(prompt->calls, 1);
		QVERIFY(trace.correctPin);
		QVERIFY(trace.correctObject);
		QVERIFY(trace.correctMechanism);
		checkAdjacent(trace.providerCalls, "sign-init", "context-login");
		checkAdjacent(trace.providerCalls, "context-login", "sign");
	}

	void ordinaryOrMissingAttribute_data()
	{
		QTest::addColumn<int>("reply");
		QTest::newRow("false") << int(AttributeReply::Ordinary);
		QTest::newRow("missing") << int(AttributeReply::Missing);
	}

	void ordinaryOrMissingAttribute()
	{
		QFETCH(int, reply);
		trace.attribute = AttributeReply(reply);
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.sign(), 3);
		}
		QCOMPARE(trace.attributeReads, 1);
		QCOMPARE(trace.contextLogins, 0);
		QCOMPARE(trace.ordinaryLogins, 0);
		QCOMPARE(trace.signatures, 1);
		QCOMPARE(prompt->calls, 0);
		QCOMPARE(trace.sessions, 0);
		checkAdjacent(trace.providerCalls, "sign-init", "sign");
	}

	void cancellationStopsSigning()
	{
		prompt->answers = {pw_cancel};
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.sign(), -1);
		}
		QCOMPARE(prompt->calls, 1);
		QCOMPARE(trace.contextLogins, 0);
		QCOMPARE(trace.signatures, 0);
		QCOMPARE(trace.sessions, 0);
		QVERIFY(trace.providerCalls.contains("sign-init"));
		QVERIFY(!trace.providerCalls.contains("sign"));
	}

	void rejectedPinStopsSigning_data()
	{
		QTest::addColumn<qulonglong>("loginResult");
		QTest::newRow("incorrect-pin") << qulonglong(CKR_PIN_INCORRECT);
		QTest::newRow("already-logged-in") << qulonglong(CKR_USER_ALREADY_LOGGED_IN);
	}

	void rejectedPinStopsSigning()
	{
		QFETCH(qulonglong, loginResult);
		prompt->answers = {pw_ok};
		trace.loginResult = CK_RV(loginResult);
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.sign(), -1);
		}
		QCOMPARE(prompt->calls, 1);
		QVERIFY(prompt->pinPrompt);
		QCOMPARE(trace.contextLogins, 1);
		QCOMPARE(trace.signatures, 0);
		QCOMPARE(trace.sessions, 0);
		QVERIFY(trace.correctPin);
		QVERIFY(!trace.providerCalls.contains("sign"));
	}

	void databasePasswordIsNotTheContextPin()
	{
		const QByteArray databasePassword("mock-database-password");
		PwDialogCore::cmdline_passwd = databasePassword;
		prompt->answers = {pw_ok};
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.sign(), 3);
		}
		QCOMPARE(prompt->calls, 1);
		QVERIFY(prompt->pinPrompt);
		QCOMPARE(trace.contextLogins, 1);
		QCOMPARE(trace.signatures, 1);
		QVERIFY(trace.correctPin);
		QCOMPARE(QByteArray(PwDialogCore::cmdline_passwd), databasePassword);
	}

	void protectedAuthenticationPath_data()
	{
		QTest::addColumn<bool>("gui");
		QTest::newRow("console") << false;
		QTest::newRow("gui") << true;
	}

	void protectedAuthenticationPath()
	{
		QFETCH(bool, gui);
		is_gui_app = gui;
		trace.protectedPath = true;
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.sign(), 3);
		}
		QCOMPARE(prompt->calls, 0);
		QCOMPARE(trace.contextLogins, 1);
		QCOMPARE(trace.signatures, 1);
		QVERIFY(trace.correctPin);
		checkAdjacent(trace.providerCalls, "sign-init", "context-login");
		checkAdjacent(trace.providerCalls, "context-login", "sign");
	}

	void invalidAttributeStopsSigning_data()
	{
		QTest::addColumn<int>("reply");
		QTest::newRow("malformed") << int(AttributeReply::Malformed);
		QTest::newRow("noncanonical") << int(AttributeReply::Noncanonical);
		QTest::newRow("provider-error") << int(AttributeReply::Failed);
	}

	void invalidAttributeStopsSigning()
	{
		QFETCH(int, reply);
		trace.attribute = AttributeReply(reply);
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.sign(), -1);
		}
		QCOMPARE(trace.attributeReads, 1);
		QCOMPARE(prompt->calls, 0);
		QCOMPARE(trace.contextLogins, 0);
		QCOMPARE(trace.signatures, 0);
		QCOMPARE(trace.sessions, 0);
		QVERIFY(!trace.providerCalls.contains("sign-init"));
	}

	void authenticatesEachDecryption()
	{
		prompt->answers = {pw_ok, pw_ok};
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.decrypt(), 3);
			QCOMPARE(key.decrypt(), 3);
		}
		QCOMPARE(trace.attributeReads, 2);
		QCOMPARE(trace.contextLogins, 2);
		QCOMPARE(trace.ordinaryLogins, 0);
		QCOMPARE(trace.decryptions, 2);
		QCOMPARE(prompt->calls, 2);
		QVERIFY(prompt->pinPrompt);
		QVERIFY(trace.correctPin);
		QVERIFY(trace.correctObject);
		QVERIFY(trace.correctMechanism);
		QCOMPARE(trace.sessions, 0);
		checkAdjacent(trace.providerCalls, "decrypt-init", "context-login");
		checkAdjacent(trace.providerCalls, "context-login", "decrypt");
		for (const QString &description : prompt->descriptions) {
			QVERIFY(description.contains("Mock token"));
			QVERIFY(description.contains("for this decryption"));
		}
	}

	void opensslPrivateDecryptUsesTheSameAuthentication()
	{
		prompt->answers = {pw_ok};
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.decryptThroughOpenSSL(), 3);
		}
		QCOMPARE(trace.attributeReads, 1);
		QCOMPARE(trace.contextLogins, 1);
		QCOMPARE(trace.decryptions, 1);
		QCOMPARE(prompt->calls, 1);
		QVERIFY(trace.correctPin);
		checkAdjacent(trace.providerCalls, "decrypt-init", "context-login");
		checkAdjacent(trace.providerCalls, "context-login", "decrypt");
	}

	void ordinaryOrMissingAttributeDecrypts_data()
	{
		QTest::addColumn<int>("reply");
		QTest::newRow("false") << int(AttributeReply::Ordinary);
		QTest::newRow("missing") << int(AttributeReply::Missing);
	}

	void ordinaryOrMissingAttributeDecrypts()
	{
		QFETCH(int, reply);
		trace.attribute = AttributeReply(reply);
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.decrypt(), 3);
		}
		QCOMPARE(trace.attributeReads, 1);
		QCOMPARE(trace.contextLogins, 0);
		QCOMPARE(trace.ordinaryLogins, 0);
		QCOMPARE(trace.decryptions, 1);
		QCOMPARE(prompt->calls, 0);
		QCOMPARE(trace.sessions, 0);
		checkAdjacent(trace.providerCalls, "decrypt-init", "decrypt");
	}

	void cancellationStopsDecryption()
	{
		prompt->answers = {pw_cancel};
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.decrypt(), -1);
		}
		QCOMPARE(prompt->calls, 1);
		QCOMPARE(trace.contextLogins, 0);
		QCOMPARE(trace.decryptions, 0);
		QCOMPARE(trace.sessions, 0);
		QVERIFY(trace.providerCalls.contains("decrypt-init"));
		QVERIFY(!trace.providerCalls.contains("decrypt"));
	}

	void failedDecryptInitDoesNotPromptOrRetry()
	{
		trace.decryptInitResult = CKR_USER_NOT_LOGGED_IN;
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.decrypt(), -1);
		}
		QCOMPARE(trace.attributeReads, 1);
		QCOMPARE(trace.providerCalls.count("decrypt-init"), 1);
		QCOMPARE(trace.contextLogins, 0);
		QCOMPARE(trace.decryptions, 0);
		QCOMPARE(prompt->calls, 0);
		QCOMPARE(trace.sessions, 0);
	}

	void rejectedPinStopsDecryption_data()
	{
		QTest::addColumn<qulonglong>("loginResult");
		QTest::newRow("incorrect-pin") << qulonglong(CKR_PIN_INCORRECT);
		QTest::newRow("already-logged-in") << qulonglong(CKR_USER_ALREADY_LOGGED_IN);
	}

	void rejectedPinStopsDecryption()
	{
		QFETCH(qulonglong, loginResult);
		prompt->answers = {pw_ok};
		trace.loginResult = CK_RV(loginResult);
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.decrypt(), -1);
		}
		QCOMPARE(prompt->calls, 1);
		QCOMPARE(trace.contextLogins, 1);
		QCOMPARE(trace.decryptions, 0);
		QCOMPARE(trace.sessions, 0);
		QVERIFY(trace.correctPin);
		QVERIFY(!trace.providerCalls.contains("decrypt"));
	}

	void databasePasswordIsNotTheDecryptionPin()
	{
		const QByteArray databasePassword("mock-database-password");
		PwDialogCore::cmdline_passwd = databasePassword;
		prompt->answers = {pw_ok};
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.decrypt(), 3);
		}
		QCOMPARE(prompt->calls, 1);
		QCOMPARE(trace.contextLogins, 1);
		QCOMPARE(trace.decryptions, 1);
		QVERIFY(trace.correctPin);
		QCOMPARE(QByteArray(PwDialogCore::cmdline_passwd), databasePassword);
	}

	void protectedAuthenticationPathDecrypts_data()
	{
		QTest::addColumn<bool>("gui");
		QTest::newRow("console") << false;
		QTest::newRow("gui") << true;
	}

	void protectedAuthenticationPathDecrypts()
	{
		QFETCH(bool, gui);
		is_gui_app = gui;
		trace.protectedPath = true;
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.decrypt(), 3);
		}
		QCOMPARE(prompt->calls, 0);
		QCOMPARE(trace.contextLogins, 1);
		QCOMPARE(trace.decryptions, 1);
		QVERIFY(trace.correctPin);
		checkAdjacent(trace.providerCalls, "decrypt-init", "context-login");
		checkAdjacent(trace.providerCalls, "context-login", "decrypt");
	}

	void invalidAttributeStopsDecryption_data()
	{
		QTest::addColumn<int>("reply");
		QTest::newRow("malformed") << int(AttributeReply::Malformed);
		QTest::newRow("noncanonical") << int(AttributeReply::Noncanonical);
		QTest::newRow("provider-error") << int(AttributeReply::Failed);
	}

	void invalidAttributeStopsDecryption()
	{
		QFETCH(int, reply);
		trace.attribute = AttributeReply(reply);
		{
			TokenKey key;
			QVERIFY(key.isValid());
			QCOMPARE(key.decrypt(), -1);
		}
		QCOMPARE(trace.attributeReads, 1);
		QCOMPARE(prompt->calls, 0);
		QCOMPARE(trace.contextLogins, 0);
		QCOMPARE(trace.decryptions, 0);
		QCOMPARE(trace.sessions, 0);
		QVERIFY(!trace.providerCalls.contains("decrypt-init"));
	}
};

QTEST_MAIN(test_context_auth)
#include "test_context_auth.moc"
