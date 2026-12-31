/* Test stored-token signing through the real XCA and OpenSSL callbacks. */
#include <QTest>
#include <QLoggingCategory>
#include <QTemporaryDir>
#include <memory>
#include <openssl/err.h>
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/pki_x509req.h"
#include "mock_hsm.h"

char segv_data[1024];

namespace {
class StoredKey : public pki_scard
{
public:
	StoredKey() : pki_scard("Mock signing key") {}
	void setStoredId(const QString &hex) { object_id = hex; }
	void setStoredSerial(const QString &serial) { card_serial = serial; }
	void clearSerial() { card_serial.clear(); }
};

struct Result {
	bool acquired = false, verified = false, rejected = false;
};

Result request(StoredKey &card)
{
	Result result;
	try {
		QSharedPointer<EVP_PKEY> key(card.decryptKey(), EVP_PKEY_free);
		result.acquired = bool(key);
		if (key)
			result.verified = HsmKeys::verifyRequest(key.data(), card.getPubKey());
	} catch (const errorEx &err) {
		result.rejected = true;
		trace.invalid |= err.getString().contains(QString::fromLatin1(credential));
	}
	return result;
}

void algorithms()
{
	QTest::addColumn<bool>("ec");
	QTest::newRow("rsa3072") << false;
	QTest::newRow("p256") << true;
}
}

class test_hsm_signing : public QObject
{
	Q_OBJECT
	pkcs11_lib module{MOCK_PKCS11};
	QSharedPointer<EVP_PKEY> keys[2], others[2];

	void login(pkcs11 &session)
	{
		session.startSession(slotid(&module, primary));
		// The low-level login() role parameter differs between XCA revisions.
		// The public tokenLogin() interface selects CKU_USER on both.
		QVERIFY(!session.tokenLogin("Mock", false).isNull());
		QVERIFY(!session.needsLogin(false));
	}

	// Import only the public view and the token reference. Close the last
	// management session before the operation under test.
	void prepare(StoredKey &card, bool ec, Profile profile = Hsm,
			const QByteArray &id = nativeId)
	{
		device = {};
		trace = {};
		device.id = id;
		device.ec = ec;
		device.profile = profile;
		device.hidePublic = device.strictFilters = profile == Hsm;
		device.signingKey = keys[ec].data();
		device.publicAttrs = HsmKeys::attributes(device.signingKey);
		device.publicAttrs[CKA_CLASS] = bytes(CK_OBJECT_CLASS(CKO_PUBLIC_KEY));
		device.publicAttrs[CKA_ID] = id;
		device.publicAttrs[CKA_LABEL] = "Mock key";
		device.privateAttrs = device.publicAttrs;
		device.privateAttrs[CKA_CLASS] = bytes(CK_OBJECT_CLASS(CKO_PRIVATE_KEY));
		device.privateAttrs[CKA_ALWAYS_AUTHENTICATE] = bytes(CK_BBOOL(CK_FALSE));
		{
			pkcs11 session;
			login(session);
			card.load_token(session, pub);
		}
		QVERIFY(device.sessions.isEmpty() && device.loggedIn.isEmpty());
		QVERIFY(!trace.invalid && trace.logins == 1 && trace.closes == 1);
		QCOMPARE(card.getId(), QString::fromLatin1(id.toHex()));
		QCOMPARE(card.getSerial(), QString("00000007"));
		QCOMPARE(EVP_PKEY_eq(card.getPubKey(), keys[ec].data()), 1);
		trace = {};
	}

	void exerciseFault(Fault fault)
	{
		device.fault = fault;
		bool ec = device.ec;
		auto &view = fault == WrongPublic || fault == PublicId ?
			device.publicAttrs : device.privateAttrs;
		if (fault == PrivateKey || fault == WrongPublic || fault == PrivateType) {
			auto alternative = fault == PrivateType ? keys[!ec] : others[ec];
			const auto attrs = HsmKeys::attributes(alternative.data());
			for (auto i = attrs.cbegin(); i != attrs.cend(); ++i)
				view[i.key()] = i.value();
			if (fault != WrongPublic)
				device.signingKey = alternative.data();
		}
		if (fault == PublicId || fault == PrivateId)
			view[CKA_ID] = QByteArray::fromHex("05");
		if (fault == PrivateClass)
			view[CKA_CLASS] = bytes(CK_OBJECT_CLASS(CKO_PUBLIC_KEY));
	}

	void assertSignature(const Result &result, bool previousLogin)
	{
		QVERIFY(result.acquired && result.verified && !result.rejected);
		// With an anchor, the one login belongs to the test fixture.
		QCOMPARE(trace.prompts, 1);
		QCOMPARE(trace.logins, 1);
		QCOMPARE(trace.questions, 0);
		QCOMPARE(trace.signInit, 1);
		QCOMPARE(trace.signs, 1);
		QCOMPARE(trace.signSlot, primary);
		QCOMPARE(trace.privateQueries, 1);
		QCOMPARE(trace.privateSession, trace.signSession);
		if (!previousLogin) {
			QCOMPARE(trace.loginSlot, primary);
			QCOMPARE(trace.loginSession, trace.signSession);
		}
		QVERIFY(trace.exactIds);
	}

	void assertReadback(const QSet<CK_ATTRIBUTE_TYPE> &seen)
	{
		QVERIFY(seen.contains(CKA_ID));
		QVERIFY(seen.contains(CKA_CLASS));
		for (auto attr : HsmKeys::attributes(keys[device.ec].data()).keys())
			QVERIFY2(seen.contains(attr), qPrintable(QString("Missing attribute %1").arg(attr)));
	}

private slots:
	void initTestCase()
	{
		is_gui_app = false;
		QLoggingCategory::setFilterRules("*.debug=false");
		QVERIFY(module.isLoaded());
		pkcs11::libraries.load(QString::fromUtf8(MOCK_PKCS11));
		QVERIFY(pkcs11::libraries.loaded());
		QCOMPARE(pkcs11::libraries.rowCount(), 1);
		installMock(module.ptr());
		xcaWarning::setGui(new NoRetry);
		PwDialogCore::setGui(new Prompt);
		PwDialogCore::cmdline_passwd.cleanse();
		for (int i = 0; i < 2; i++) {
			keys[i] = HsmKeys::generate(i);
			others[i] = HsmKeys::generate(i);
			QVERIFY(keys[i] && others[i]);
			QCOMPARE(EVP_PKEY_eq(keys[i].data(), others[i].data()), 0);
			QCOMPARE(int(HsmKeys::attributes(keys[i].data()).size()), 3);
		}
	}

	void cleanup()
	{
		qInfo().noquote() << trace.events.join(' ') << "hidden" << trace.hidden
			<< "unsupported" << trace.unsupported << "open" << trace.opens
			<< "closed" << trace.closes << "find" << trace.starts
			<< "final" << trace.finals << "writes" << trace.writes;
		ERR_clear_error();
		QVERIFY(!trace.invalid);
		QCOMPARE(trace.writes, 0);
		QCOMPARE(trace.logouts, 0);
		QVERIFY(trace.prompts <= 1 && trace.logins <= 1 && trace.questions <= 1);
		QCOMPARE(trace.finals, trace.starts);
		QCOMPARE(trace.closes, trace.opens);
		QVERIFY(device.sessions.isEmpty() && device.loggedIn.isEmpty());
	}

	void cleanupTestCase()
	{
		pkcs11::libraries.remove_libs();
		PwDialogCore::setGui(nullptr);
		xcaWarning::setGui(nullptr);
	}

	// Calibration only. These calls deliberately bypass decryptKey() so a
	// broken application path cannot make every negative test appear green.
	void provider_data() { algorithms(); }
	void modificationRole_data()
	{
		QTest::addColumn<int>("profile");
		QTest::addColumn<bool>("otherModule");
		QTest::addColumn<int>("role");
		QTest::newRow("yubihsm") << int(Hsm) << false << int(CKU_USER);
		QTest::newRow("yubikey-piv") << int(Piv) << false << int(CKU_SO);
		QTest::newRow("other-yubico-model") << int(UnknownYubico) << false << int(CKU_SO);
		QTest::newRow("generic-token") << int(Generic) << false << int(CKU_USER);
		QTest::newRow("unidentified-hsm-module") << int(Hsm) << true << int(CKU_SO);
	}
	void modificationRole()
	{
		QFETCH(int, profile);
		QFETCH(bool, otherModule);
		QFETCH(int, role);
		device = {};
		trace = {};
		device.profile = Profile(profile);
		device.expectedRole = CK_USER_TYPE(role);
		device.expectedRw = true;
		device.fault = otherModule ? WrongModule : None;
		{
			pkcs11 session;
			session.startSession(slotid(&module, primary), true);
			QVERIFY(session.tokenLoginForModification());
		}
		QCOMPARE(trace.loginRole, CK_USER_TYPE(role));
		QCOMPARE(trace.prompts, 1);
		QCOMPARE(trace.logins, 1);
		QCOMPARE(trace.writes, 0);
	}
	void generationLocked()
	{
		device = {};
		trace = {};
		keyjob task("RSA:3072");
		task.slot = slotid(&module, primary);
		StoredKey card;
		bool rejected = false;
		try {
			card.generate(task);
		} catch (const errorEx &err) {
			rejected = err.getString().contains("signing-only template");
		}
		QVERIFY(rejected);
		QCOMPARE(trace.opens, 0);
		QCOMPARE(trace.prompts, 0);
		QCOMPARE(trace.logins, 0);
		QCOMPARE(trace.writes, 0);
	}
	void generationProfile_data()
	{
		QTest::addColumn<int>("profile");
		QTest::addColumn<bool>("otherModule");
		QTest::addColumn<bool>("hsm");
		QTest::newRow("yubihsm") << int(Hsm) << false << true;
		QTest::newRow("same-model-other-module") << int(Hsm) << true << false;
		QTest::newRow("piv") << int(Piv) << false << false;
		QTest::newRow("generic") << int(Generic) << false << false;
	}
	void generationProfile()
	{
		QFETCH(int, profile);
		QFETCH(bool, otherModule);
		QFETCH(bool, hsm);
		device = {};
		trace = {};
		device.profile = Profile(profile);
		device.fault = otherModule ? WrongModule : None;
		const slotid selected(&module, primary);
		pkcs11 session;
		const tkInfo info = session.tokenInfo(selected);
		QCOMPARE(pkcs11::isYubiHsmToken(selected, info), hsm);
		QCOMPARE(trace.opens, 0);
		QCOMPARE(trace.prompts, 0);
		QCOMPARE(trace.writes, 0);
	}
	void provider()
	{
		QFETCH(bool, ec);
		StoredKey card;
		prepare(card, ec);
		auto session = std::make_unique<pkcs11>();
		session->startSession(slotid(&module, primary));
		pk11_attlist visible(pk11_attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY));
		visible << card.getIdAttr();
		QVERIFY(session->objectList(visible).isEmpty());
		QCOMPARE(trace.hidden, 1);
		QVERIFY(!session->tokenLogin(card.getCardLabel(), false).isNull());
		QCOMPARE(session->objectList(visible), QList<CK_OBJECT_HANDLE>{pub});
		auto full = card.objectAttributes(true);
		QVERIFY(session->objectList(full).isEmpty());
		QCOMPARE(trace.unsupported, 1);
		pk11_attlist exact(pk11_attr_ulong(CKA_CLASS, CKO_PRIVATE_KEY));
		exact << pk11_attr_ulong(CKA_KEY_TYPE, ec ? CKK_EC : CKK_RSA) << card.getIdAttr();
		QCOMPARE(session->objectList(exact), QList<CK_OBJECT_HANDLE>{priv});
		QSharedPointer<EVP_PKEY> check(card.load_pubkey(*session, priv), EVP_PKEY_free);
		QVERIFY(check && EVP_PKEY_eq(check.data(), card.getPubKey()) == 1);
		QSharedPointer<EVP_PKEY> signer(session->getPrivateKey(card.getPubKey(), priv), EVP_PKEY_free);
		QVERIFY(signer);
		session.release(); // The OpenSSL callbacks now own the session.
		QVERIFY(HsmKeys::verifyRequest(signer.data(), card.getPubKey()));
		QCOMPARE(trace.signs, 1);
		QCOMPARE(trace.signSession, trace.loginSession);
	}

	void compatibility_data()
	{
		QTest::addColumn<int>("profile");
		QTest::addColumn<bool>("ec");
		QTest::newRow("generic-rsa") << int(Generic) << false;
		QTest::newRow("generic-ec") << int(Generic) << true;
		QTest::newRow("ykcs11-rsa") << int(Piv) << false;
		QTest::newRow("ykcs11-ec") << int(Piv) << true;
		QTest::newRow("unknown-yubico") << int(UnknownYubico) << false;
	}
	void compatibility()
	{
		QFETCH(int, profile);
		QFETCH(bool, ec);
		StoredKey card;
		prepare(card, ec, Profile(profile), QByteArray::fromHex("05"));
		const auto result = request(card);
		assertSignature(result, false);
		QCOMPARE(trace.publicQueries, 1);
		QVERIFY(trace.events.indexOf("public" + QString::number(trace.publicSession))
			< trace.events.indexOf("prompt"));
		QVERIFY(trace.filters.contains(ec ? CKA_EC_PARAMS : CKA_MODULUS));
		if (!ec)
			QVERIFY(trace.filters.contains(CKA_PUBLIC_EXPONENT));
	}

	// Allow the old private template here to expose just the discovery problem.
	void discovery_data()
	{
		QTest::addColumn<bool>("ec");
		QTest::addColumn<bool>("second");
		QTest::addColumn<bool>("visible");
		QTest::newRow("hidden-rsa") << false << false << false;
		QTest::newRow("hidden-ec") << true << false << false;
		QTest::newRow("same-key-spare-first") << false << true << true;
		QTest::newRow("hidden-spare-first") << true << true << false;
		QTest::newRow("visible-reverify-after-login") << false << false << true;
	}
	void discovery()
	{
		QFETCH(bool, ec);
		QFETCH(bool, second);
		QFETCH(bool, visible);
		StoredKey card;
		prepare(card, ec);
		device.strictFilters = false;
		device.hidePublic = !visible;
		if (second)
			device.readers.prepend(spare);
		const auto result = request(card);
		QCOMPARE(trace.loginSlot, primary);
		assertSignature(result, false);
		QCOMPARE(trace.publicQueries, 1);
		QCOMPARE(trace.publicSession, trace.loginSession);
		QVERIFY(trace.events.indexOf("login" + QString::number(trace.loginSession))
			< trace.events.indexOf("public" + QString::number(trace.publicSession)));
		QCOMPARE(trace.hidden, 0);
	}

	void refusal_data()
	{
		QTest::addColumn<int>("fault");
		QTest::addColumn<bool>("visible");
		QTest::newRow("cancel-hidden") << int(Cancel) << false;
		QTest::newRow("cancel-visible") << int(Cancel) << true;
		QTest::newRow("bad-pin-hidden") << int(BadPin) << false;
		QTest::newRow("bad-pin-visible") << int(BadPin) << true;
	}
	void refusal()
	{
		QFETCH(int, fault);
		QFETCH(bool, visible);
		StoredKey card;
		prepare(card, false);
		device.hidePublic = !visible;
		device.fault = Fault(fault);
		device.readers << spare;
		const auto result = request(card);
		QVERIFY(result.rejected && !result.acquired);
		QCOMPARE(trace.prompts, 1);
		QCOMPARE(trace.logins, fault == BadPin ? 1 : 0);
		QCOMPARE(trace.injected, trace.logins);
		if (trace.logins)
			QCOMPARE(trace.loginSlot, primary);
		QCOMPARE(trace.privateQueries, 0);
		QCOMPARE(trace.signInit, 0);
		QCOMPARE(trace.questions, 0);
	}

	void identity_data()
	{
		QTest::addColumn<int>("fault");
		QTest::newRow("spare-only") << int(WrongSerial);
		QTest::newRow("indistinguishable-readers") << int(Ambiguous);
		QTest::newRow("replacement-on-open") << int(Swapped);
		QTest::newRow("same-vendor-other-model") << int(WrongModel);
		QTest::newRow("same-model-other-vendor") << int(WrongVendor);
		QTest::newRow("same-token-other-library") << int(WrongModule);
		QTest::newRow("missing-device-serial") << int(MissingSerial);
		QTest::newRow("missing-stored-serial") << int(None);
	}
	void identity()
	{
		QFETCH(int, fault);
		StoredKey card;
		prepare(card, false);
		// Expose the same public key to defeat accidental protection by H2.
		device.hidePublic = device.strictFilters = false;
		device.fault = Fault(fault);
		if (fault == Ambiguous)
			device.readers << spare;
		if (fault == None)
			card.clearSerial();
		const auto result = request(card);
		QCOMPARE(trace.logins, 0);
		QCOMPARE(trace.prompts, 0);
		QCOMPARE(trace.privateQueries, 0);
		QCOMPARE(trace.signInit, 0);
		QVERIFY(result.rejected && !result.acquired);
	}

	void placeholderSerial_data()
	{
		QTest::addColumn<bool>("ec");
		QTest::addColumn<bool>("otherSlot");
		QTest::newRow("rsa-same-slot") << false << false;
		QTest::newRow("rsa-other-slot") << false << true;
		QTest::newRow("ec-same-slot") << true << false;
		QTest::newRow("ec-other-slot") << true << true;
	}
	void placeholderSerial()
	{
		QFETCH(bool, ec);
		QFETCH(bool, otherSlot);
		StoredKey card;
		prepare(card, ec);
		card.setStoredSerial("00000000");
		const CK_SLOT_ID selected = otherSlot ? spare : primary;
		device.readers = {selected};
		device.serialOverrides[selected] = "00000000";
		const auto result = request(card);
		QVERIFY(result.rejected && !result.acquired && !result.verified);
		QCOMPARE(trace.opens, 0);
		QCOMPARE(trace.prompts, 0);
		QCOMPARE(trace.logins, 0);
		QCOMPARE(trace.questions, 0);
		QCOMPARE(trace.publicQueries, 0);
		QCOMPARE(trace.privateQueries, 0);
		QCOMPARE(trace.signInit, 0);
		QCOMPARE(trace.signs, 0);
	}

	void storedId_data()
	{
		QTest::addColumn<QString>("hex");
		QTest::newRow("empty") << QString();
		QTest::newRow("odd") << QString("005");
		QTest::newRow("nonhex") << QString("00x05");
	}
	void storedId()
	{
		QFETCH(QString, hex);
		StoredKey card;
		prepare(card, false);
		card.setStoredId(hex);
		device.hidePublic = device.strictFilters = false;
		const auto result = request(card);
		QCOMPARE(trace.publicQueries, 0);
		QCOMPARE(trace.privateQueries, 0);
		QCOMPARE(trace.logins, 0);
		QCOMPARE(trace.prompts, 0);
		QCOMPARE(trace.signInit, 0);
		QVERIFY(result.rejected && !result.acquired);
	}

	// Hold a second session open on the same slot. A new session inherits
	// the login even in the current two-session XCA lookup path.
	void privateSearch_data() { algorithms(); }
	void privateSearch()
	{
		QFETCH(bool, ec);
		StoredKey card;
		prepare(card, ec);
		pkcs11 anchor;
		login(anchor);
		QCOMPARE(trace.logins, 1);
		const auto result = request(card);
		QCOMPARE(trace.publicQueries, 1);
		QCOMPARE(trace.privateQueries, 1);
		QCOMPARE(trace.unsupported, 0);
		QVERIFY(trace.narrow && trace.exactIds);
		assertSignature(result, true);
		QVERIFY(!anchor.needsLogin(false));
	}

	void binding_data()
	{
		QTest::addColumn<int>("fault");
		QTest::addColumn<bool>("ec");
		for (bool ec : {false, true}) {
			const auto row = [ec](const char *name, Fault fault) {
				QTest::newRow((QByteArray(ec ? "ec-" : "rsa-") + name).constData())
					<< int(fault) << ec;
			};
			row("public-missing", MissingPublic);
			row("public-duplicate", DuplicatePublic);
			row("public-different-key", WrongPublic);
			row("public-short-id", PublicId);
			row("public-read-error", PublicRead);
			row("private-missing", MissingPrivate);
			row("private-duplicate", DuplicatePrivate);
			row("private-short-id", PrivateId);
			row("private-other-algorithm", PrivateType);
			row("private-wrong-class", PrivateClass);
			row("private-different-key", PrivateKey);
			row("private-read-error", PrivateRead);
		}
	}
	void binding()
	{
		QFETCH(int, fault);
		QFETCH(bool, ec);
		StoredKey card;
		prepare(card, ec);
		exerciseFault(Fault(fault));
		// Isolate identity checks from both lookup failures. Faults model
		// inconsistent provider results, not known hardware behavior.
		device.strictFilters = false;
		pkcs11 anchor;
		login(anchor);
		const auto result = request(card);
		bool publicFault = fault == MissingPublic || fault == DuplicatePublic ||
			fault == WrongPublic || fault == PublicId || fault == PublicRead;
		QCOMPARE(trace.publicQueries, 1);
		QCOMPARE(trace.hidden, 0);
		QCOMPARE(trace.unsupported, 0);
		QCOMPARE(trace.privateQueries, publicFault ? 0 : 1);
		QCOMPARE(trace.logins, 1); // The anchor only.
		QVERIFY(!anchor.needsLogin(false));
		QCOMPARE(trace.prompts, 1);
		QCOMPARE(trace.signInit, 0);
		QCOMPARE(trace.signs, 0);
		QVERIFY(result.rejected && !result.acquired);
		if (fault == PublicRead || fault == PrivateRead)
			QCOMPARE(trace.injected, 1);
	}

	void failures_data()
	{
		QTest::addColumn<int>("fault");
		QTest::newRow("find-init") << int(InitError);
		QTest::newRow("find") << int(FindError);
		QTest::newRow("find-final") << int(FinalError);
		QTest::newRow("sign-denied") << int(Denied);
		QTest::newRow("removed-at-sign-init") << int(Removed);
		QTest::newRow("sign-failed") << int(SignError);
		QTest::newRow("invalid-signature") << int(CorruptSignature);
	}
	void failures()
	{
		QFETCH(int, fault);
		StoredKey card;
		prepare(card, false);
		device.fault = Fault(fault);
		device.hidePublic = device.strictFilters = false;
		const auto result = request(card);
		const bool lookup = fault == InitError || fault == FindError || fault == FinalError;
		QCOMPARE(trace.prompts, 1);
		QCOMPARE(trace.logins, 1);
		QCOMPARE(trace.questions, 0);
		QCOMPARE(trace.privateQueries, 1);
		QCOMPARE(trace.injected, 1);
		QCOMPARE(trace.signInit, lookup ? 0 : 1);
		QCOMPARE(trace.signs, fault == SignError || fault == CorruptSignature ? 1 : 0);
		QVERIFY(!result.verified);
		QCOMPARE(result.acquired, !lookup);
		QCOMPARE(result.rejected, lookup);
	}

	// Both real module restrictions, as seen by a fresh signing operation.
	void signing_data()
	{
		QTest::addColumn<bool>("ec");
		QTest::addColumn<QByteArray>("id");
		QTest::newRow("rsa-leading-zero") << false << nativeId;
		QTest::newRow("rsa-metadata") << false << longId;
		QTest::newRow("ec-leading-zero") << true << nativeId;
		QTest::newRow("ec-metadata") << true << longId;
	}
	void signing()
	{
		QFETCH(bool, ec);
		QFETCH(QByteArray, id);
		StoredKey card;
		prepare(card, ec, Hsm, id);
		const auto result = request(card);
		QVERIFY(result.acquired);
		assertSignature(result, false);
		QCOMPARE(trace.publicQueries, 1);
		QCOMPARE(trace.publicSession, trace.loginSession);
		QCOMPARE(trace.unsupported, 0);
		QCOMPARE(trace.hidden, 0);
		QVERIFY(trace.narrow);
		assertReadback(trace.publicReads);
		assertReadback(trace.privateReads);
	}

	void reopened_data()
	{
		QTest::addColumn<bool>("ec");
		QTest::addColumn<bool>("hsm");
		QTest::newRow("control-rsa") << false << false;
		QTest::newRow("control-ec") << true << false;
		QTest::newRow("hsm-rsa") << false << true;
		QTest::newRow("hsm-ec") << true << true;
	}
	void reopened()
	{
		QFETCH(bool, ec);
		QFETCH(bool, hsm);
		QTemporaryDir directory;
		QVERIFY(directory.isValid());
		const auto path = directory.filePath("signing.xdb");
		struct Close {
			~Close() {
				Database.close();
				PwDialogCore::cmdline_passwd.cleanse();
				pkcs11::libraries.load(QString::fromUtf8(MOCK_PKCS11));
			}
		} close;
		auto card = std::make_unique<StoredKey>();
		prepare(*card, ec, hsm ? Hsm : Generic, ec ? longId : nativeId);
		PwDialogCore::cmdline_passwd = "mock-db-only";
		Database.open(path);
		QVERIFY(Database.isOpen());
		Settings["pkcs11path"] = QString::fromUtf8(MOCK_PKCS11);
		QVERIFY(Database.insert(card.release()));
		Database.close();
		QVERIFY(!pkcs11::libraries.loaded());
		PwDialogCore::cmdline_passwd = "mock-db-only";
		Database.open(path);
		QVERIFY(Database.isOpen() && PwDialogCore::cmdline_passwd.isEmpty());
		QVERIFY(pkcs11::libraries.loaded());
		QCOMPARE(pkcs11::libraries.rowCount(), 1);
		const auto stored = Database.model<db_key>()->getAllKeys();
		QCOMPARE(int(stored.size()), 1);
		auto restored = dynamic_cast<pki_scard *>(stored.first());
		QVERIFY(restored);
		QCOMPARE(restored->getId(), QString::fromLatin1(device.id.toHex()));
		QCOMPARE(restored->getSerial(), QString("00000007"));
		QCOMPARE(EVP_PKEY_eq(restored->getPubKey(), keys[ec].data()), 1);
		x509name subject;
		subject.addEntryByNid(NID_commonName, "reopened.xca.test");
		pki_x509req csr;
		try {
			csr.createReq(restored, subject, digest(NID_sha256), extList());
		} catch (const errorEx &) {
			QFAIL("XCA could not create the CSR with the reopened token reference");
		}
		QCOMPARE(trace.prompts, 1);
		QCOMPARE(trace.logins, 1);
		QCOMPARE(trace.signs, 1);
		QCOMPARE(trace.signSlot, primary);
		QVERIFY(trace.exactIds);
		QVERIFY(csr.verify());
		QCOMPARE(X509_REQ_verify(csr.getReq(), keys[ec].data()), 1);
	}
};

QTEST_GUILESS_MAIN(test_hsm_signing)
#include "test_hsm_signing.moc"
