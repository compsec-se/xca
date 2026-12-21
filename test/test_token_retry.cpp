/* Check token discovery through the CLI and scripted interactive decisions. */
#include <QFile>
#include <QLoggingCategory>
#include <QTemporaryDir>
#include <QTest>
#include <cstring>
#include <openssl/core_names.h>
#include "lib/PwDialogCore.h"
#include "lib/XcaWarningCore.h"
#include "lib/database_model.h"
#include "lib/pki_crl.h"
#include "lib/pki_multi.h"
#include "lib/pki_scard.h"
#include "lib/pki_x509req.h"
#include "widgets/XcaWarning.h"

char segv_data[1024];
int read_cmdline(int, char **, bool, pki_multi **);

namespace {
enum State {
	NoProvider, Empty, OtherId, OtherKey, SlotError, Removed, SearchError,
	ReadError, LateArrival, Match, SecondSlot, FirstProbeError, GrowingList
};

struct Trace {
	State state = Match;
	int calls = 0, lists = 0, attempts = 0, opens = 0, closes = 0;
	int searches = 0, reads = 0;
	int questions = 0, retries = 0, errors = 0, prompts = 0, checks = 0;
	int logins = 0, privateSearches = 0, signs = 0;
	bool found = false, guarded = false, unexpected = false;
} seen;

class Console : public xcaWarningCore
{
	bool okcancel(const QString &message) override
	{
		// Let the real console decide twice. Never run an unbounded loop.
		if (++seen.questions > 2) {
			seen.guarded = true;
			return false;
		}
		bool again = xcaWarningCore::okcancel(message);
		if (again)
			seen.retries++;
		return again;
	}
	void error(const QString &) override { seen.errors++; }
};

// Script only the button choice. No widgets or physical devices are needed.
class Interactive : public xcaWarningGui
{
	bool retry, insert;
public:
	Interactive(bool retry, bool insert) : retry(retry), insert(insert) {}
	bool okcancel(const QString &) override
	{
		if (++seen.questions != 1 || !retry)
			return false;
		if (insert)
			seen.state = Match;
		return true;
	}
};

class CancelPin : public PwDialogUI_i
{
	open_result execute(pass_info *info, Passwd *, bool write, bool) override
	{
		pass_info pin({}, {});
		pin.setPin();
		seen.unexpected |= write || pin.getType() != info->getType();
		seen.prompts++;
		return pw_cancel;
	}
};

QMap<CK_ATTRIBUTE_TYPE, QByteArray> attributes;
QByteArray otherModulus;

bool twoSlots()
{
	return seen.state == SecondSlot || seen.state == GrowingList;
}

void installMock(CK_FUNCTION_LIST *f)
{
	f->C_GetInfo = [](CK_INFO *info) -> CK_RV {
		*info = {};
		return CKR_OK;
	};
	f->C_GetSlotList = [](CK_BBOOL present, CK_SLOT_ID_PTR ids,
				CK_ULONG_PTR count) -> CK_RV {
		seen.calls++;
		seen.unexpected |= !present;
		if (seen.state == SlotError || (seen.state == FirstProbeError && seen.calls == 1))
			return CKR_DEVICE_ERROR;
		CK_ULONG size = twoSlots() ? 2 : 1;
		// In the late case the device appears only after an automatic OK.
		if (seen.state == Empty || (seen.state == LateArrival && !seen.retries))
			size = 0;
		if (!ids && seen.state == GrowingList)
			size = 1;
		CK_ULONG capacity = *count;
		*count = size;
		if (!ids)
			return CKR_OK;
		if (capacity < size)
			return CKR_BUFFER_TOO_SMALL;
		seen.lists++;
		for (CK_ULONG i = 0; i < size; i++)
			ids[i] = i + 1;
		return CKR_OK;
	};
	f->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *info) -> CK_RV {
		*info = {};
		info->flags = CKF_LOGIN_REQUIRED;
		memcpy(info->label, "Mock", 4);
		memcpy(info->serialNumber, "TEST001", 7);
		return CKR_OK;
	};
	f->C_OpenSession = [](CK_SLOT_ID id, CK_FLAGS, void *, CK_NOTIFY,
				CK_SESSION_HANDLE_PTR handle) -> CK_RV {
		seen.attempts++;
		if (seen.state == Removed)
			return CKR_TOKEN_NOT_PRESENT;
		*handle = id;
		seen.opens++;
		return CKR_OK;
	};
	f->C_CloseSession = [](CK_SESSION_HANDLE) -> CK_RV {
		seen.closes++;
		return CKR_OK;
	};
	f->C_GetSessionInfo = [](CK_SESSION_HANDLE, CK_SESSION_INFO *info) -> CK_RV {
		*info = {};
		info->state = CKS_RO_PUBLIC_SESSION;
		seen.checks++;
		return CKR_OK;
	};
	f->C_GetAttributeValue = [](CK_SESSION_HANDLE session, CK_OBJECT_HANDLE,
				CK_ATTRIBUTE_PTR attr, CK_ULONG count) -> CK_RV {
		if (count != 1 || !attributes.contains(attr->type))
			return CKR_ATTRIBUTE_TYPE_INVALID;
		seen.reads++;
		if (seen.state == ReadError)
			return CKR_DEVICE_ERROR;
		bool other = seen.state == OtherKey || (twoSlots() && session == 1);
		const auto &value = other && attr->type == CKA_MODULUS ?
				otherModulus : attributes[attr->type];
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
		seen.searches++;
		bool publicKey = false, matchingId = false;
		for (CK_ULONG i = 0; i < count; ++i) {
			if (attrs[i].type == CKA_ID)
				matchingId = attributes[CKA_ID] == QByteArray(
					static_cast<const char *>(attrs[i].pValue), attrs[i].ulValueLen);
			if (attrs[i].type == CKA_CLASS) {
				auto cls = *static_cast<CK_OBJECT_CLASS *>(attrs[i].pValue);
				publicKey = cls == CKO_PUBLIC_KEY;
				if (cls == CKO_PRIVATE_KEY)
					seen.privateSearches++;
			}
		}
		seen.unexpected |= !matchingId || !publicKey;
		if (seen.state == SearchError)
			return CKR_DEVICE_ERROR;
		seen.found = matchingId && publicKey && seen.state != OtherId;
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
	f->C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_ULONG) -> CK_RV {
		seen.logins++;
		return CKR_FUNCTION_FAILED;
	};
	f->C_SignInit = [](CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) -> CK_RV {
		seen.signs++;
		return CKR_FUNCTION_FAILED;
	};
	f->C_Sign = [](CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) -> CK_RV {
		seen.signs++;
		return CKR_FUNCTION_FAILED;
	};
}
}

class test_token_retry : public QObject
{
	Q_OBJECT
	QTemporaryDir dir;
	pkcs11_lib module{MOCK_PKCS11};

	QString path(bool provider) const
	{
		return dir.filePath(provider ? "mock.xdb" : "none.xdb");
	}

	void checkSafety()
	{
		QVERIFY(!seen.unexpected);
		QCOMPARE(seen.closes, seen.opens);
		QCOMPARE(seen.logins, 0);
		QCOMPARE(seen.privateSearches, 0);
		QCOMPARE(seen.signs, 0);
	}

private slots:
	void initTestCase()
	{
		QLoggingCategory::setFilterRules("*.debug=false");
		QVERIFY(dir.isValid());
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		xcaWarning::setGui(new Console);
		PwDialogCore::setGui(new CancelPin);
		PwDialogCore::cmdline_passwd = "mock-db";
		Database.open(path(false));
		QVERIFY(Database.isOpen());
		Settings["pkcs11path"] = QString();

		// Two disposable RSA keys let us test a different public key at the same ID.
		QSharedPointer<EVP_PKEY> key(EVP_PKEY_Q_keygen(nullptr, nullptr,
					"RSA", size_t(2048)), EVP_PKEY_free);
		QSharedPointer<EVP_PKEY> clientKey(EVP_PKEY_Q_keygen(nullptr, nullptr,
					"RSA", size_t(2048)), EVP_PKEY_free);
		QVERIFY(key && clientKey);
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
		BIGNUM *bn = nullptr;
		QVERIFY(EVP_PKEY_get_bn_param(clientKey.data(), OSSL_PKEY_PARAM_RSA_N, &bn));
		otherModulus = pk11_attr_data(CKA_MODULUS, bn).getData();
		QVERIFY(otherModulus != attributes[CKA_MODULUS]);
		auto *card = new pki_scard("Mock key");
		{
			pkcs11 session;
			session.startSession(slotid(&module, 1));
			card->load_token(session, 1);
		}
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

		auto *request = new pki_x509req("Request");
		x509name client;
		client.addEntryByNid(NID_commonName, "client.test");
		request->setSubject(client);
		QVERIFY(X509_REQ_set_version(request->getReq(), 0));
		QVERIFY(X509_REQ_set_pubkey(request->getReq(), clientKey.data()));
		QVERIFY(X509_REQ_sign(request->getReq(), clientKey.data(), EVP_sha256()) > 0);
		QVERIFY(Database.insert(request));
		Database.close();
		QVERIFY(QFile::copy(path(false), path(true)));
		PwDialogCore::cmdline_passwd = "mock-db";
		Database.open(path(true));
		Settings["pkcs11path"] = QString::fromUtf8(MOCK_PKCS11);
		Database.close();
	}

	void cleanup()
	{
		Database.close();
		PwDialogCore::cmdline_passwd.cleanse();
	}

	void cleanupTestCase()
	{
		PwDialogCore::setGui(nullptr);
		xcaWarning::setGui(nullptr);
	}

	void console_data()
	{
		QTest::addColumn<bool>("crl");
		QTest::addColumn<int>("scenario");
		QTest::addColumn<bool>("match");
		for (bool crl : {false, true}) {
			const QByteArray name = crl ? "crl-" : "issue-";
			auto row = [&](const char *tag, State state, bool match = false) {
				QTest::newRow(name + tag) << crl << int(state) << match;
			};
			row("no-provider", NoProvider);
			row("empty", Empty);
			row("other-id", OtherId);
			row("other-key", OtherKey);
			row("slot-error", SlotError);
			row("removed", Removed);
			row("search-error", SearchError);
			row("read-error", ReadError);
			row("late-arrival", LateArrival);
			row("match", Match, true);
			row("second-slot", SecondSlot, true);
			row("first-probe-error", FirstProbeError, true);
			row("growing-list", GrowingList, true);
		}
	}

	void console()
	{
		QFETCH(bool, crl);
		QFETCH(int, scenario);
		QFETCH(bool, match);
		seen = {};
		seen.state = State(scenario);
		xcaWarning::setGui(new Console);
		const bool provider = seen.state != NoProvider;
		const auto copy = dir.filePath(QString::fromLatin1(QTest::currentDataTag()) + ".xdb");
		QVERIFY(QFile::copy(path(provider), copy));
		QList<QByteArray> options = {"xca", "--no-gui", "--database=" + copy.toUtf8()};
		if (crl)
			options << "--crlgen=Issuer";
		else
			options << "--sign-req=Request" << "--signer=Issuer";
		QVector<char *> args;
		for (auto &arg : options)
			args << arg.data();
		args << nullptr;
		pki_multi *items = nullptr;
		read_cmdline(options.size(), args.data(), true, &items);
		QScopedPointer<pki_multi> result(items);
		qInfo("slotCalls=%d lists=%d attempts=%d opens=%d closes=%d searches=%d "
			"reads=%d questions=%d retries=%d guard=%d checks=%d prompts=%d "
			"logins=%d privateSearches=%d signs=%d",
			seen.calls, seen.lists, seen.attempts, seen.opens, seen.closes,
			seen.searches, seen.reads, seen.questions, seen.retries, seen.guarded,
			seen.checks, seen.prompts, seen.logins, seen.privateSearches, seen.signs);
		QVERIFY(Database.isOpen());
		QCOMPARE(pkcs11::libraries.loaded(), provider);
		QVERIFY(result && result->get().isEmpty());
		QCOMPARE(Store.getAll<pki_x509>().size(), 1);
		QVERIFY(Store.getAll<pki_crl>().isEmpty());
		const auto requests = Store.getAll<pki_x509req>();
		QCOMPARE(requests.size(), 1);
		QVERIFY(!requests.first()->getDone());
		checkSafety();
		QCOMPARE(seen.errors, 1);
		QCOMPARE(seen.calls > 0, provider);
		if (seen.state == Removed)
			QVERIFY(seen.attempts > 0 && !seen.opens);
		if (seen.state == OtherKey || seen.state == ReadError || twoSlots())
			QVERIFY(seen.reads > 0);
		if (seen.state == OtherId || seen.state == SearchError)
			QVERIFY(seen.searches > 0 && !seen.reads);
		if (seen.state == LateArrival)
			QVERIFY2(!seen.prompts, "An automatic retry reached the PIN handler");
		QCOMPARE(seen.checks, match ? 1 : 0);
		QCOMPARE(seen.prompts, match ? 1 : 0);
		QVERIFY2(!seen.guarded, "Console retried token discovery without user input");
		QCOMPARE(seen.retries, 0);
		QVERIFY(seen.questions <= (match || !provider ? 0 : 1));
		// Enumeration includes count probes and possibly a buffer resize.
		QVERIFY(seen.calls <= (seen.state == GrowingList ? 4 : 3));
		QVERIFY(seen.lists <= 1);
		if (twoSlots())
			QCOMPARE(seen.searches, 2);
	}

	void interactive_data()
	{
		QTest::addColumn<int>("initial");
		QTest::addColumn<bool>("retry");
		QTest::addColumn<bool>("insert");
		QTest::addColumn<int>("questions");
		QTest::newRow("cancel") << int(Empty) << false << false << 1;
		QTest::newRow("retry-cancel") << int(OtherKey) << true << false << 2;
		QTest::newRow("insert") << int(Empty) << true << true << 1;
		QTest::newRow("recover") << int(SlotError) << true << true << 1;
		QTest::newRow("already-present") << int(Match) << false << false << 0;
	}

	void interactive()
	{
		QFETCH(int, initial);
		QFETCH(bool, retry);
		QFETCH(bool, insert);
		QFETCH(int, questions);
		PwDialogCore::cmdline_passwd = "mock-db";
		Database.open(path(true));
		const auto cards = Store.getAll<pki_scard>();
		QCOMPARE(cards.size(), 1);
		seen = {};
		seen.state = State(initial);
		xcaWarning::setGui(new Interactive(retry, insert));
		slotid slot{};
		const bool match = insert || initial == Match;
		QCOMPARE(cards.first()->prepare_card(&slot), match);
		QCOMPARE(seen.questions, questions);
		if (match)
			QCOMPARE(slot.id, CK_SLOT_ID(1));
		QCOMPARE(seen.prompts, 0);
		checkSafety();
	}
};

QTEST_GUILESS_MAIN(test_token_retry)
#include "test_token_retry.moc"
