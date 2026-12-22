/* Check YKCS11 generation templates without a token or real credentials. */
#include <QApplication>
#include <QMap>
#include <QTest>
#include <cstring>

#include "lib/pki_key.h"
#include "lib/pki_scard.h"
#include "lib/pkcs11.h"
#include "lib/ykcs11_policy.h"

char segv_data[1024];

namespace {
constexpr CK_ATTRIBUTE_TYPE pinAttribute = CKA_VENDOR_DEFINED + 0x59554202UL;
constexpr CK_ATTRIBUTE_TYPE touchAttribute = CKA_VENDOR_DEFINED + 0x59554201UL;

enum class Provider {
	Ykcs11,
	Generic,
	OtherYubico,
	YubiHsm,
	InfoError,
	InfoMissing,
};

struct Template {
	QMap<CK_ATTRIBUTE_TYPE, QList<QByteArray>> values;
	int count(CK_ATTRIBUTE_TYPE type) const { return values.value(type).size(); }
	QByteArray value(CK_ATTRIBUTE_TYPE type) const
	{
		return values.value(type).value(0);
	}
};

struct Trace {
	Provider provider = Provider::Ykcs11;
	CK_VERSION firmwareVersion{5, 8};
	CK_RV generationResult = CKR_FUNCTION_FAILED;
	int sessions = 0;
	int sessionOpens = 0;
	int infoReads = 0;
	int generations = 0;
	bool mechanismCorrect = true;
	Template publicTemplate;
	Template privateTemplate;
} trace;

void setField(CK_UTF8CHAR *field, size_t length, const char *text)
{
	memset(field, ' ', length);
	const size_t size = strlen(text);
	memcpy(field, text, size < length ? size : length);
}

Template capture(CK_ATTRIBUTE_PTR attrs, CK_ULONG count)
{
	Template result;
	for (CK_ULONG i = 0; i < count; ++i) {
		if (attrs[i].type != pinAttribute && attrs[i].type != touchAttribute &&
			attrs[i].type != CKA_ALWAYS_AUTHENTICATE)
			continue;
		const char *bytes = static_cast<const char *>(attrs[i].pValue);
		result.values[attrs[i].type].append(
			QByteArray(bytes, int(attrs[i].ulValueLen)));
	}
	return result;
}

void installMock(CK_FUNCTION_LIST *f)
{
	f->C_GetInfo = [](CK_INFO *info) -> CK_RV {
		++trace.infoReads;
		if (trace.provider == Provider::InfoError)
			return CKR_FUNCTION_FAILED;
		*info = {};
		info->libraryVersion = {2, 7};
		setField(info->manufacturerID, sizeof(info->manufacturerID),
			trace.provider == Provider::Generic ? "Example vendor" :
			"Yubico (www.yubico.com)");
		setField(info->libraryDescription, sizeof(info->libraryDescription),
			trace.provider == Provider::Ykcs11 ?
			"PKCS#11 PIV Library (SP-800-73)" : "Other PKCS#11 library");
		return CKR_OK;
	};
	if (trace.provider == Provider::InfoMissing)
		f->C_GetInfo = nullptr;
	f->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *info) -> CK_RV {
		*info = {};
		info->firmwareVersion = trace.firmwareVersion;
		setField(info->manufacturerID, sizeof(info->manufacturerID),
			trace.provider == Provider::Generic ? "Example vendor" :
			"Yubico (www.yubico.com)");
		setField(info->model, sizeof(info->model),
			trace.provider == Provider::YubiHsm ? "YubiHSM 2" : "YubiKey YK5");
		setField(info->label, sizeof(info->label), "Synthetic token");
		return CKR_OK;
	};
	f->C_OpenSession = [](CK_SLOT_ID, CK_FLAGS, void *, CK_NOTIFY,
			CK_SESSION_HANDLE_PTR handle) -> CK_RV {
		*handle = 1;
		++trace.sessionOpens;
		++trace.sessions;
		return CKR_OK;
	};
	f->C_CloseSession = [](CK_SESSION_HANDLE) -> CK_RV {
		--trace.sessions;
		return CKR_OK;
	};
	f->C_GenerateKeyPair = [](CK_SESSION_HANDLE, CK_MECHANISM_PTR mechanism,
			CK_ATTRIBUTE_PTR pub, CK_ULONG nPub,
			CK_ATTRIBUTE_PTR priv, CK_ULONG nPriv,
			CK_OBJECT_HANDLE_PTR, CK_OBJECT_HANDLE_PTR) -> CK_RV {
		++trace.generations;
		trace.mechanismCorrect &= mechanism &&
			mechanism->mechanism == CKM_RSA_PKCS_KEY_PAIR_GEN;
		trace.publicTemplate = capture(pub, nPub);
		trace.privateTemplate = capture(priv, nPriv);
		return trace.generationResult;
	};
}

QString attempt(pkcs11_lib &module, const Ykcs11GenerationPolicy &policy)
{
	pkcs11 session;
	session.startSession(slotid(&module, 1), true);
	pk11_attr_data id(CKA_ID, QByteArray(1, 5));
	try {
		session.generateKey("Synthetic key", CKM_RSA_PKCS_KEY_PAIR_GEN,
			3072, NID_undef, id, policy);
	} catch (const errorEx &error) {
		return error.getString();
	}
	return {};
}

void checkOneByte(const Template &attrs, CK_ATTRIBUTE_TYPE type, int expected)
{
	if (expected < 0) {
		QCOMPARE(attrs.count(type), 0);
		return;
	}
	QCOMPARE(attrs.count(type), 1);
	const QByteArray value = attrs.value(type);
	QCOMPARE(value.size(), 1);
	QCOMPARE(static_cast<unsigned char>(value.at(0)),
		static_cast<unsigned char>(expected));
}
}

class test_generation_policy : public QObject
{
	Q_OBJECT

private slots:
	void init() { trace = {}; }

	void jobConstructorsKeepDeviceDefaults()
	{
		keyjob defaultJob;
		keyjob parsedJob("RSA:3072");
		QVERIFY(!defaultJob.policy.explicitPolicy());
		QVERIFY(!parsedJob.policy.explicitPolicy());
		QCOMPARE(parsedJob.toString(), QString("RSA:3072"));
	}

	void omittedPoliciesStayOmitted_data()
	{
		QTest::addColumn<int>("provider");
		QTest::newRow("ykcs11") << int(Provider::Ykcs11);
		QTest::newRow("generic") << int(Provider::Generic);
		QTest::newRow("yubihsm") << int(Provider::YubiHsm);
		QTest::newRow("info-missing") << int(Provider::InfoMissing);
	}

	void omittedPoliciesStayOmitted()
	{
		QFETCH(int, provider);
		trace.provider = Provider(provider);
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		const QString error = attempt(module, {});
		QVERIFY(error.contains("C_GenerateKeyPair"));
		QCOMPARE(trace.generations, 1);
		QVERIFY(trace.mechanismCorrect);
		QCOMPARE(trace.sessions, 0);
		checkOneByte(trace.publicTemplate, pinAttribute, -1);
		checkOneByte(trace.publicTemplate, touchAttribute, -1);
		checkOneByte(trace.privateTemplate, pinAttribute, -1);
		checkOneByte(trace.privateTemplate, touchAttribute, -1);
		QCOMPARE(trace.privateTemplate.count(CKA_ALWAYS_AUTHENTICATE), 0);
	}

	void policyPreflightPrecedesSessionAndLogin()
	{
		trace.provider = Provider::Generic;
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		keyjob job("RSA:3072");
		job.slot = slotid(&module, 1);
		job.policy.pin = Ykcs11GenerationPolicy::Pin::Once;
		pki_scard card("Synthetic key");
		bool rejected = false;
		try {
			card.generate(job);
		} catch (const errorEx &error) {
			rejected = !error.isEmpty();
		}
		QVERIFY(rejected);
		QCOMPARE(trace.sessions, 0);
		QCOMPARE(trace.sessionOpens, 0);
		QCOMPARE(trace.generations, 0);
	}

	void invalidPolicyPrecedesSessionAndLogin()
	{
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		keyjob job("RSA:3072");
		job.slot = slotid(&module, 1);
		job.policy.pin = static_cast<Ykcs11GenerationPolicy::Pin>(1);
		pki_scard card("Synthetic key");
		bool rejected = false;
		try {
			card.generate(job);
		} catch (const errorEx &error) {
			rejected = !error.isEmpty();
		}
		QVERIFY(rejected);
		QCOMPARE(trace.sessions, 0);
		QCOMPARE(trace.sessionOpens, 0);
		QCOMPARE(trace.generations, 0);
	}

	void firmwareLimits_data()
	{
		QTest::addColumn<int>("major");
		QTest::addColumn<int>("minor");
		QTest::addColumn<bool>("cachedTouch");
		QTest::addColumn<bool>("allowed");
		QTest::newRow("unknown") << 0 << 0 << false << false;
		QTest::newRow("pre-policy") << 3 << 9 << false << false;
		QTest::newRow("pin-once-4.0") << 4 << 0 << false << true;
		QTest::newRow("cached-too-old") << 4 << 2 << true << false;
		QTest::newRow("cached-4.3") << 4 << 3 << true << true;
	}

	void firmwareLimits()
	{
		QFETCH(int, major);
		QFETCH(int, minor);
		QFETCH(bool, cachedTouch);
		QFETCH(bool, allowed);
		trace.firmwareVersion = {CK_BYTE(major), CK_BYTE(minor)};
		Ykcs11GenerationPolicy policy;
		if (cachedTouch)
			policy.touch = Ykcs11GenerationPolicy::Touch::Cached;
		else
			policy.pin = Ykcs11GenerationPolicy::Pin::Once;
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		const QString error = attempt(module, policy);
		QVERIFY(!error.isEmpty());
		QCOMPARE(trace.generations, allowed ? 1 : 0);
		QCOMPARE(trace.sessions, 0);
		if (allowed)
			checkOneByte(trace.privateTemplate,
				cachedTouch ? touchAttribute : pinAttribute,
				cachedTouch ? 3 : 2);
	}

	void unsupportedFirmwarePreflight_data()
	{
		QTest::addColumn<int>("major");
		QTest::addColumn<int>("minor");
		QTest::addColumn<bool>("cachedTouch");
		QTest::newRow("unknown") << 0 << 0 << false;
		QTest::newRow("pre-policy") << 3 << 9 << false;
		QTest::newRow("cached-too-old") << 4 << 2 << true;
	}

	void unsupportedFirmwarePreflight()
	{
		QFETCH(int, major);
		QFETCH(int, minor);
		QFETCH(bool, cachedTouch);
		trace.firmwareVersion = {CK_BYTE(major), CK_BYTE(minor)};
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		keyjob job("RSA:3072");
		job.slot = slotid(&module, 1);
		if (cachedTouch)
			job.policy.touch = Ykcs11GenerationPolicy::Touch::Cached;
		else
			job.policy.pin = Ykcs11GenerationPolicy::Pin::Once;
		pki_scard card("Synthetic key");
		bool rejected = false;
		try {
			card.generate(job);
		} catch (const errorEx &error) {
			rejected = !error.isEmpty();
		}
		QVERIFY(rejected);
		QCOMPARE(trace.sessionOpens, 0);
		QCOMPARE(trace.sessions, 0);
		QCOMPARE(trace.generations, 0);
	}

	void explicitPolicies_data()
	{
		QTest::addColumn<int>("pin");
		QTest::addColumn<int>("touch");
		QTest::newRow("pin-once") << 2 << 0;
		QTest::newRow("pin-always") << 3 << 0;
		QTest::newRow("touch-never") << 0 << 1;
		QTest::newRow("touch-always") << 0 << 2;
		QTest::newRow("touch-cached") << 0 << 3;
		QTest::newRow("pin-once-touch-cached") << 2 << 3;
		QTest::newRow("pin-always-touch-always") << 3 << 2;
	}

	void explicitPolicies()
	{
		QFETCH(int, pin);
		QFETCH(int, touch);
		Ykcs11GenerationPolicy policy;
		policy.pin = static_cast<Ykcs11GenerationPolicy::Pin>(pin);
		policy.touch = static_cast<Ykcs11GenerationPolicy::Touch>(touch);
		QVERIFY(policy.explicitPolicy());
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		const QString error = attempt(module, policy);
		QVERIFY(error.contains("C_GenerateKeyPair"));
		QCOMPARE(trace.generations, 1);
		QCOMPARE(trace.sessions, 0);
		QVERIFY(trace.mechanismCorrect);
		checkOneByte(trace.publicTemplate, pinAttribute, -1);
		checkOneByte(trace.publicTemplate, touchAttribute, -1);
		QCOMPARE(trace.publicTemplate.count(CKA_ALWAYS_AUTHENTICATE), 0);
		checkOneByte(trace.privateTemplate, pinAttribute, pin ? pin : -1);
		checkOneByte(trace.privateTemplate, touchAttribute, touch ? touch : -1);
		QCOMPARE(trace.privateTemplate.count(CKA_ALWAYS_AUTHENTICATE), 0);
	}

	void otherProvidersRejectExplicitPolicies_data()
	{
		QTest::addColumn<int>("provider");
		QTest::newRow("generic") << int(Provider::Generic);
		QTest::newRow("other-yubico-library") << int(Provider::OtherYubico);
		QTest::newRow("yubihsm") << int(Provider::YubiHsm);
		QTest::newRow("info-error") << int(Provider::InfoError);
		QTest::newRow("info-missing") << int(Provider::InfoMissing);
	}

	void otherProvidersRejectExplicitPolicies()
	{
		QFETCH(int, provider);
		trace.provider = Provider(provider);
		Ykcs11GenerationPolicy policy;
		policy.pin = Ykcs11GenerationPolicy::Pin::Once;
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		const QString error = attempt(module, policy);
		QVERIFY(!error.isEmpty());
		QCOMPARE(trace.generations, 0);
		QCOMPARE(trace.sessions, 0);
	}

	void providerRejectionDoesNotRetry_data()
	{
		QTest::addColumn<qulonglong>("result");
		QTest::newRow("template-inconsistent") << qulonglong(CKR_TEMPLATE_INCONSISTENT);
		QTest::newRow("attribute-unknown") << qulonglong(CKR_ATTRIBUTE_TYPE_INVALID);
	}

	void providerRejectionDoesNotRetry()
	{
		QFETCH(qulonglong, result);
		trace.generationResult = CK_RV(result);
		Ykcs11GenerationPolicy policy;
		policy.pin = Ykcs11GenerationPolicy::Pin::Always;
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		const QString error = attempt(module, policy);
		QVERIFY(error.contains("C_GenerateKeyPair"));
		QCOMPARE(trace.generations, 1);
		QCOMPARE(trace.sessions, 0);
		checkOneByte(trace.privateTemplate, pinAttribute, 3);
	}
};

QTEST_MAIN(test_generation_policy)
#include "test_generation_policy.moc"
