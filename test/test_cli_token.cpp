/* Check credential routing through the command dispatcher and a mock token. */
#include <QFile>
#include <QLoggingCategory>
#include <QTemporaryDir>
#include <QTest>
#include <openssl/core_names.h>
#include "lib/PwDialogCore.h"
#include "lib/XcaWarningCore.h"
#include "lib/database_model.h"
#include "lib/pki_crl.h"
#include "lib/pki_evp.h"
#include "lib/pki_multi.h"
#include "lib/pki_scard.h"
#include "lib/pki_x509req.h"

char segv_data[1024];
int read_cmdline(int, char **, bool, pki_multi **);

namespace {
const QByteArray dbPassword("synthetic-db-marker");
const QByteArray tokenPin("synthetic-token-marker");

struct Observations {
	int sessions = 0, checks = 0, logins = 0, pinPrompts = 0;
	int retries = 0, errors = 0, privateSearches = 0;
	bool authenticated = false, acceptPin = false, found = false;
	bool sawDbPassword = false, sawPin = false, unexpected = false;
} seen;

class Prompts : public PwDialogUI_i
{
	open_result execute(pass_info *info, Passwd *out, bool write, bool) override
	{
		pass_info pin({}, {});
		pin.setPin();
		if (write || info->getType() != pin.getType()) {
			seen.unexpected = true;
			return pw_cancel;
		}
		seen.pinPrompts++;
		if (!seen.acceptPin)
			return pw_cancel;
		*out = tokenPin;
		return pw_ok;
	}
};

class Messages : public xcaWarningCore
{
	bool okcancel(const QString &) override
	{
		seen.retries++;
		return false;
	}
	void error(const QString &) override { seen.errors++; }
};

QMap<CK_ATTRIBUTE_TYPE, QByteArray> attributes;

void installMock(CK_FUNCTION_LIST *f)
{
	f->C_GetSlotList = [](CK_BBOOL, CK_SLOT_ID_PTR ids, CK_ULONG_PTR count) -> CK_RV {
		if (ids && *count < 1)
			return CKR_BUFFER_TOO_SMALL;
		if (ids)
			ids[0] = 1;
		*count = 1;
		return CKR_OK;
	};
	f->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *info) -> CK_RV {
		*info = {};
		info->flags = CKF_LOGIN_REQUIRED;
		return CKR_OK;
	};
	f->C_OpenSession = [](CK_SLOT_ID, CK_FLAGS, void *, CK_NOTIFY,
				CK_SESSION_HANDLE_PTR handle) -> CK_RV {
		*handle = 1;
		seen.sessions++;
		return CKR_OK;
	};
	f->C_CloseSession = [](CK_SESSION_HANDLE) -> CK_RV {
		seen.sessions--;
		return CKR_OK;
	};
	f->C_GetSessionInfo = [](CK_SESSION_HANDLE, CK_SESSION_INFO *info) -> CK_RV {
		*info = {};
		info->state = seen.authenticated ? CKS_RO_USER_FUNCTIONS : CKS_RO_PUBLIC_SESSION;
		seen.checks++;
		return CKR_OK;
	};
	f->C_GetAttributeValue = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE,
				CK_ATTRIBUTE_PTR attr, CK_ULONG count) -> CK_RV {
		if (count != 1 || !attributes.contains(attr->type))
			return CKR_ATTRIBUTE_TYPE_INVALID;
		const auto &value = attributes[attr->type];
		if (attr->pValue) {
			if (attr->ulValueLen < CK_ULONG(value.size()))
				return CKR_BUFFER_TOO_SMALL;
			memcpy(attr->pValue, value.constData(), value.size());
		}
		attr->ulValueLen = value.size();
		return CKR_OK;
	};
	f->C_FindObjectsInit = [](CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR attrs,
				CK_ULONG count) -> CK_RV {
		// Expose the public key for discovery. Stop before any signature.
		bool publicKey = false, matchingId = false;
		for (CK_ULONG i = 0; i < count; ++i) {
			if (attrs[i].type == CKA_ID) {
				matchingId = attributes[CKA_ID] == QByteArray(
					static_cast<const char *>(attrs[i].pValue), attrs[i].ulValueLen);
			}
			if (attrs[i].type != CKA_CLASS)
				continue;
			auto cls = *static_cast<CK_OBJECT_CLASS *>(attrs[i].pValue);
			publicKey = cls == CKO_PUBLIC_KEY;
			if (cls == CKO_PRIVATE_KEY)
				seen.privateSearches++;
		}
		seen.found = publicKey && matchingId;
		return CKR_OK;
	};
	f->C_FindObjects = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR objects,
				CK_ULONG max, CK_ULONG_PTR count) -> CK_RV {
		*count = seen.found && max ? 1 : 0;
		if (*count)
			objects[0] = 1;
		seen.found = false;
		return CKR_OK;
	};
	f->C_FindObjectsFinal = [](CK_SESSION_HANDLE) -> CK_RV { return CKR_OK; };
	f->C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin,
			CK_ULONG size) -> CK_RV {
		seen.logins++;
		// Record only comparisons against test markers. Never retain or print bytes.
		auto matches = [=](const QByteArray &marker) {
			return pin && size == CK_ULONG(marker.size()) &&
				!memcmp(pin, marker.constData(), size);
		};
		const bool db = matches(dbPassword), token = matches(tokenPin);
		seen.sawDbPassword |= db;
		seen.sawPin |= token;
		seen.unexpected |= user != CKU_USER || (!db && !token);
		return CKR_OK;
	};
}
}

class test_cli_token : public QObject
{
	Q_OBJECT
	QTemporaryDir dir;
	pkcs11_lib module{MOCK_PKCS11};

	QString path() const { return dir.filePath("fixture.xdb"); }
	QString passwordFile() const { return dir.filePath("marker.txt"); }

	void dispatch(QList<QByteArray> options, bool softwareKey = false)
	{
		QString db = path();
		if (softwareKey) {
			// A prior software key operation consumes the database credential.
			db = dir.filePath(QString::fromLatin1(QTest::currentDataTag()) + ".xdb");
			QVERIFY(QFile::copy(path(), db));
			options << "--keygen=RSA:2048";
		}
		options.prepend("--database=" + db.toUtf8());
		options.prepend("--no-gui");
		options.prepend("xca");
		QVector<char *> args;
		for (auto &s : options)
			args << s.data();
		args << nullptr;
		pki_multi *items = nullptr;
		read_cmdline(options.size(), args.data(), true, &items);
		QScopedPointer<pki_multi> result(items);
		QVERIFY(Database.isOpen());
		QVERIFY(result);
		const auto created = result->get();
		QCOMPARE(int(created.size()), softwareKey ? 1 : 0);
		if (softwareKey)
			QVERIFY(dynamic_cast<pki_evp *>(created.first()));
	}

private slots:
	void initTestCase()
	{
		QLoggingCategory::setFilterRules("*.debug=false");
		QVERIFY(dir.isValid());
		QVERIFY(module.isLoaded());
		QFile file(passwordFile());
		QVERIFY(file.open(QIODevice::WriteOnly));
		QCOMPARE(file.write(dbPassword), qint64(dbPassword.size()));
		file.close();
		installMock(module.ptr());
		xcaWarning::setGui(new Messages);
		PwDialogCore::setGui(new Prompts);
		dispatch({"--password=pass:" + dbPassword});
		QVERIFY(pki_evp::validateDatabasePassword(pki_evp::passwd));
		QVERIFY(PwDialogCore::cmdline_passwd.isEmpty());
		QVERIFY(!seen.unexpected);
		Settings["pkcs11path"] = QString::fromUtf8(MOCK_PKCS11);

		// Create a transient issuer. Only its public key goes into the mock.
		QSharedPointer<EVP_PKEY> key(EVP_PKEY_Q_keygen(nullptr, nullptr,
					"RSA", size_t(2048)), EVP_PKEY_free);
		QVERIFY(key);
		CK_KEY_TYPE type = CKK_RSA;
		attributes[CKA_KEY_TYPE] = QByteArray(reinterpret_cast<char *>(&type), sizeof(type));
		attributes[CKA_ID] = QByteArray(1, 5);
		attributes[CKA_LABEL] = "Mock key";
		for (auto attr : {CKA_MODULUS, CKA_PUBLIC_EXPONENT}) {
			BIGNUM *bn = nullptr;
			const char *param = attr == CKA_MODULUS ?
				OSSL_PKEY_PARAM_RSA_N : OSSL_PKEY_PARAM_RSA_E;
			QVERIFY(EVP_PKEY_get_bn_param(key.data(), param, &bn));
			attributes[attr] = pk11_attr_data(attr, bn).getData();
		}
		pkcs11 session;
		session.startSession(slotid(&module, 1));
		auto *card = new pki_scard("Mock key");
		card->load_token(session, 1);
		QVERIFY(Database.insert(card));

		auto *issuer = new pki_x509("Issuer");
		x509name subject;
		subject.addEntryByNid(NID_commonName, "Mock issuer");
		issuer->setSubject(subject);
		issuer->setIssuer(subject);
		issuer->setSerial(a1int(1L));
		issuer->setNotBefore(a1time::now());
		issuer->setNotAfter(a1time::now().addDays(30));
		issuer->setPubKey(card);
		X509 *cert = issuer->getCert();
		X509V3_CTX context{};
		X509V3_set_ctx(&context, cert, cert, nullptr, nullptr, 0);
		for (int nid : {NID_basic_constraints, NID_subject_key_identifier}) {
			const char *value = nid == NID_basic_constraints ? "critical,CA:TRUE" : "hash";
			QSharedPointer<X509_EXTENSION> ext(X509V3_EXT_nconf_nid(
					nullptr, &context, nid, value), X509_EXTENSION_free);
			QVERIFY(ext && X509_add_ext(cert, ext.data(), -1));
		}
		QVERIFY(X509_sign(cert, key.data(), EVP_sha256()) > 0);
		QVERIFY(Database.insert(issuer));
		QVERIFY(issuer->getRefKey() == card);

		QSharedPointer<EVP_PKEY> clientKey(EVP_PKEY_Q_keygen(nullptr, nullptr,
					"RSA", size_t(2048)), EVP_PKEY_free);
		QVERIFY(clientKey);
		auto *request = new pki_x509req("Request");
		x509name client;
		client.addEntryByNid(NID_commonName, "client.test");
		request->setSubject(client);
		QVERIFY(X509_REQ_set_version(request->getReq(), 0));
		QVERIFY(X509_REQ_set_pubkey(request->getReq(), clientKey.data()));
		QVERIFY(X509_REQ_sign(request->getReq(), clientKey.data(), EVP_sha256()) > 0);
		QVERIFY(Database.insert(request));
		Database.close();
	}

	void cleanup()
	{
		Database.close();
		PwDialogCore::cmdline_passwd.cleanse();
	}

	void cleanupTestCase()
	{
		cleanup();
		PwDialogCore::setGui(nullptr);
		xcaWarning::setGui(nullptr);
	}

	void credentials_data()
	{
		QTest::addColumn<bool>("crl");
		QTest::addColumn<QByteArray>("option");
		QTest::addColumn<bool>("acceptPin");
		QTest::addColumn<bool>("authenticated");
		QTest::addColumn<bool>("softwareKey");
		for (bool crl : {false, true}) {
			const QByteArray name = crl ? "crl-" : "issue-";
			const QByteArray password = "--password=pass:" + dbPassword;
			auto row = [&](const char *tag, QByteArray option, bool pin = false,
					bool authenticated = false, bool software = false) {
				QTest::newRow(name + tag) << crl << option << pin << authenticated << software;
			};
			row("no-password", {});
			row("empty", "--password=pass:");
			row("sql-only", "--sqlpass=pass:sql-marker");
			row("pin", {}, true);
			row("authenticated", password, false, true);
			row("consumed", password, false, false, true);
			row("db-cancel", password);
			row("db-pin", password, true);
			row("db-file", "--password=file:" + passwordFile().toUtf8());
		}
	}

	void credentials()
	{
		QFETCH(bool, crl);
		QFETCH(QByteArray, option);
		QFETCH(bool, acceptPin);
		QFETCH(bool, authenticated);
		QFETCH(bool, softwareKey);
		seen = {};
		seen.acceptPin = acceptPin;
		seen.authenticated = authenticated;
		QList<QByteArray> options = crl ? QList<QByteArray>{"--crlgen=Issuer"} :
				QList<QByteArray>{"--sign-req=Request", "--signer=Issuer"};
		if (!option.isEmpty())
			options << option;
		dispatch(options, softwareKey);
		QCOMPARE(pkcs11::libraries.rowCount(), 1);
		QCOMPARE(Store.getAll<pki_x509>().size(), 1);
		QVERIFY(Store.getAll<pki_crl>().isEmpty());
		const auto requests = Store.getAll<pki_x509req>();
		QCOMPARE(int(requests.size()), 1);
		QVERIFY(!requests.first()->getDone());
		QCOMPARE(seen.retries, 0);
		QCOMPARE(seen.checks, 1);
		QCOMPARE(seen.sessions, 0);
		QCOMPARE(seen.errors, 1);
		QVERIFY(!seen.unexpected);
		if (seen.sawDbPassword) {
			QCOMPARE(seen.pinPrompts, 0);
			QCOMPARE(seen.logins, 1);
			QCOMPARE(seen.privateSearches, 1);
			QVERIFY(!seen.sawPin);
		}
		QVERIFY2(!seen.sawDbPassword, "C_Login received the database credential");
		QCOMPARE(seen.pinPrompts, authenticated ? 0 : 1);
		QCOMPARE(seen.logins, acceptPin ? 1 : 0);
		QCOMPARE(seen.sawPin, acceptPin);
		QCOMPARE(seen.privateSearches, authenticated || acceptPin ? 1 : 0);
	}
};

QTEST_GUILESS_MAIN(test_cli_token)
#include "test_cli_token.moc"
