/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2023 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QTest>

#include "widgets/MainWindow.h"
#include "ui_MainWindow.h"
#include "widgets/NewKey.h"
#include "ui_NewKey.h"
#include "main.h"

#ifdef MOCK_PKCS11
#include <cstring>

#include "lib/pkcs11.h"
#include "lib/settings.h"

namespace {
enum class PolicyProvider { Ykcs11, OtherYubico, Generic, InfoError, TokenError };

struct PolicyTrace {
	PolicyProvider provider{PolicyProvider::Ykcs11};
	CK_VERSION firmware{5, 8};
	int sessions{};
	int logins{};
	int generations{};
	int creations{};
} policyTrace;

void policyField(CK_UTF8CHAR *field, size_t length, const char *value)
{
	memset(field, ' ', length);
	const size_t size = strlen(value);
	memcpy(field, value, size < length ? size : length);
}

void installPolicyMock(CK_FUNCTION_LIST *functions)
{
	functions->C_GetSlotList = [](CK_BBOOL, CK_SLOT_ID_PTR slotIds,
				CK_ULONG_PTR count) -> CK_RV {
		if (slotIds)
			slotIds[0] = 7;
		*count = 1;
		return CKR_OK;
	};
	functions->C_GetMechanismList = [](CK_SLOT_ID, CK_MECHANISM_TYPE_PTR mechanisms,
				CK_ULONG_PTR count) -> CK_RV {
		if (mechanisms)
			mechanisms[0] = CKM_RSA_PKCS_KEY_PAIR_GEN;
		*count = 1;
		return CKR_OK;
	};
	functions->C_GetMechanismInfo = [](CK_SLOT_ID, CK_MECHANISM_TYPE,
				CK_MECHANISM_INFO_PTR info) -> CK_RV {
		*info = {};
		info->ulMinKeySize = 2048;
		info->ulMaxKeySize = 4096;
		return CKR_OK;
	};
	functions->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO_PTR info) -> CK_RV {
		if (policyTrace.provider == PolicyProvider::TokenError)
			return CKR_TOKEN_NOT_PRESENT;
		*info = {};
		policyField(info->label, sizeof(info->label), "Policy test token");
		policyField(info->manufacturerID, sizeof(info->manufacturerID),
			policyTrace.provider == PolicyProvider::Generic ?
			"Example vendor" : "Yubico (www.yubico.com)");
		policyField(info->model, sizeof(info->model), "YubiKey YK5");
		policyField(info->serialNumber, sizeof(info->serialNumber), "SYNTHETIC");
		info->firmwareVersion = policyTrace.firmware;
		return CKR_OK;
	};
	functions->C_GetInfo = [](CK_INFO_PTR info) -> CK_RV {
		if (policyTrace.provider == PolicyProvider::InfoError)
			return CKR_FUNCTION_FAILED;
		*info = {};
		policyField(info->manufacturerID, sizeof(info->manufacturerID),
			policyTrace.provider == PolicyProvider::Generic ?
			"Example vendor" : "Yubico (www.yubico.com)");
		policyField(info->libraryDescription, sizeof(info->libraryDescription),
			policyTrace.provider == PolicyProvider::Ykcs11 ?
			"PKCS#11 PIV Library (SP-800-73)" : "Other PKCS#11 library");
		return CKR_OK;
	};
	functions->C_OpenSession = [](CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR,
				CK_NOTIFY, CK_SESSION_HANDLE_PTR) -> CK_RV {
		++policyTrace.sessions;
		return CKR_FUNCTION_NOT_SUPPORTED;
	};
	functions->C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE,
				CK_UTF8CHAR_PTR, CK_ULONG) -> CK_RV {
		++policyTrace.logins;
		return CKR_FUNCTION_NOT_SUPPORTED;
	};
	functions->C_GenerateKeyPair = [](CK_SESSION_HANDLE, CK_MECHANISM_PTR,
				CK_ATTRIBUTE_PTR, CK_ULONG, CK_ATTRIBUTE_PTR, CK_ULONG,
				CK_OBJECT_HANDLE_PTR, CK_OBJECT_HANDLE_PTR) -> CK_RV {
		++policyTrace.generations;
		return CKR_FUNCTION_NOT_SUPPORTED;
	};
	functions->C_CreateObject = [](CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR,
				CK_ULONG, CK_OBJECT_HANDLE_PTR) -> CK_RV {
		++policyTrace.creations;
		return CKR_FUNCTION_NOT_SUPPORTED;
	};
}

class PolicyModule
{
	pkcs11_lib *module{};
public:
	PolicyModule()
	{
		// Never enumerate or finalize a provider loaded outside this fixture.
		if (pkcs11::libraries.rowCount() || pkcs11::libraries.loaded())
			return;
		pkcs11::libraries.add_lib(MOCK_PKCS11);
		module = pkcs11::libraries.libByModelIndex(
			pkcs11::libraries.index(0));
		if (loaded())
			installPolicyMock(module->ptr());
	}
	~PolicyModule()
	{
		if (module)
			pkcs11::libraries.remove_libs();
	}
	bool loaded() const { return module && module->isLoaded(); }
};

int policyTokenIndex(const NewKey &dialog)
{
	for (int i = 0; i < dialog.keyType->count(); ++i)
		if (dialog.keyType->itemText(i).contains("Policy test token"))
			return i;
	return -1;
}

bool noPolicyWrites()
{
	return policyTrace.sessions == 0 && policyTrace.logins == 0 &&
		policyTrace.generations == 0 && policyTrace.creations == 0;
}
}
#endif

void test_main::newKey()
{
	/* RSA 3012 bit key - Remember as default */
	NewKey *dlg = new NewKey(mainwin, "Alfons");
	dlg->show();
	Q_ASSERT(QTest::qWaitForWindowActive(dlg));
	QVERIFY(dlg->keyLength->isEditable());
	const int rsa3072 = dlg->keyLength->findText("3072 bit");
	QVERIFY(rsa3072 >= 0);
	dlg->keyLength->setCurrentIndex(rsa3072);
	QCOMPARE(dlg->getKeyJob().ktype.name, "RSA");
	QCOMPARE(dlg->getKeyJob().size, 3072);
	dlg->keyLength->setEditText("3012 bit");
	QCOMPARE(dlg->rememberDefault->isChecked(), false);
	dlg->rememberDefault->setChecked(true);
	dlg->accept();
	keyjob job = dlg->getKeyJob();
	QCOMPARE(job.ktype.name, "RSA");
	QCOMPARE(job.size, 3012);
	delete dlg;

	/* Remembered RSA:3012 key. Change to EC:secp521r1 */
	dlg = new NewKey(mainwin, "Erwin");
	dlg->show();
	Q_ASSERT(QTest::qWaitForWindowActive(dlg));
	QCOMPARE(dlg->rememberDefault->isChecked(), false);
	QCOMPARE(job.toString(), dlg->getKeyJob().toString());
#ifndef OPENSSL_NO_EC
	/* Curve box visible after selecting EC Key */
	QCOMPARE(dlg->curveBox->isVisible(),false);
	QCOMPARE(dlg->curveLabel->isVisible(),false);
	dlg->keyType->setCurrentIndex(2);
	QCOMPARE(dlg->curveBox->isVisible(),true);
	QCOMPARE(dlg->curveLabel->isVisible(),true);
	dlg->curveBox->setCurrentIndex(2);
	QCOMPARE(dlg->getKeyJob().toString(), "EC:secp521r1");
#ifdef EVP_PKEY_ED25519
	/* Select Edwards Curve */
	dlg->keyType->setCurrentIndex(3);
	QCOMPARE(dlg->getKeyJob().toString(), "ED25519");
	/* Neither key size nor curve is visible */
	QCOMPARE(dlg->curveBox->isVisible(),false);
	QCOMPARE(dlg->curveLabel->isVisible(),false);
	QCOMPARE(dlg->keyLength->isVisible(),false);
	QCOMPARE(dlg->keySizeLabel->isVisible(),false);
#endif
	/* Back to EC and previously set curve is set */
	dlg->keyType->setCurrentIndex(2);
	QCOMPARE(dlg->getKeyJob().toString(), "EC:secp521r1");
#endif
	dlg->accept();
	delete dlg;

	/* Open dialog again and RSA:3012 is remembered */
	dlg = new NewKey(mainwin, "Otto");
	dlg->show();
	Q_ASSERT(QTest::qWaitForWindowActive(dlg));
	QCOMPARE(dlg->rememberDefault->isChecked(), false);
	QCOMPARE(job.toString(), dlg->getKeyJob().toString());
	QCOMPARE(dlg->curveBox->isVisible(),false);
	QCOMPARE(dlg->curveLabel->isVisible(),false);
#ifndef OPENSSL_NO_EC
	/* Select EC and remember as default */
	dlg->keyType->setCurrentIndex(2);
	dlg->curveBox->setCurrentIndex(2);

	QCOMPARE(dlg->curveBox->isVisible(),true);
	QCOMPARE(dlg->curveLabel->isVisible(),true);
	QCOMPARE(dlg->getKeyJob().toString(), "EC:secp521r1");
	dlg->rememberDefault->setChecked(true);
	dlg->accept();
	delete dlg;

	/* Now "EC:secp521r1" is remembered as default */
	dlg = new NewKey(mainwin, "Heini");
	dlg->show();
	Q_ASSERT(QTest::qWaitForWindowActive(dlg));
	QCOMPARE(dlg->getKeyJob().toString(), "EC:secp521r1");
	QCOMPARE(dlg->rememberDefault->isChecked(), false);
#endif
#if defined(EVP_PKEY_ML_DSA_65) && defined(NID_ML_KEM_768)
	/* The post quantum parameter sets are grouped by algorithm family */
	dlg->keyType->setCurrentIndex(dlg->keyType->findText("ML-DSA"));
	QCOMPARE(dlg->keyType->currentText(), QString("ML-DSA"));
	QCOMPARE(dlg->paramBox->isVisible(), true);
	QCOMPARE(dlg->paramLabel->isVisible(), true);
	QCOMPARE(dlg->paramBox->count(), 3);
	QCOMPARE(dlg->getKeyJob().toString(), QString("ML-DSA-44"));
	dlg->paramBox->setCurrentIndex(1);
	QCOMPARE(dlg->getKeyJob().toString(), QString("ML-DSA-65"));
	QCOMPARE(dlg->keyLength->isVisible(), false);

	dlg->keyType->setCurrentIndex(dlg->keyType->findText("ML-KEM"));
	QCOMPARE(dlg->paramBox->count(), 3);
	QCOMPARE(dlg->getKeyJob().toString(), QString("ML-KEM-512"));

	/* The parameter set is remembered per algorithm family */
	dlg->keyType->setCurrentIndex(dlg->keyType->findText("ML-DSA"));
	QCOMPARE(dlg->getKeyJob().toString(), QString("ML-DSA-65"));
	dlg->keyType->setCurrentIndex(dlg->keyType->findText("ML-KEM"));
	dlg->paramBox->setCurrentIndex(2);
	QCOMPARE(dlg->getKeyJob().toString(), QString("ML-KEM-1024"));
	dlg->keyType->setCurrentIndex(dlg->keyType->findText("ML-DSA"));
	QCOMPARE(dlg->getKeyJob().toString(), QString("ML-DSA-65"));
	dlg->keyType->setCurrentIndex(dlg->keyType->findText("ML-KEM"));
	QCOMPARE(dlg->getKeyJob().toString(), QString("ML-KEM-1024"));

#ifdef EVP_PKEY_SLH_DSA_SHA2_128S
	/* 12 parameter sets, SHA2 and SHAKE separated */
	dlg->keyType->setCurrentIndex(dlg->keyType->findText("SLH-DSA"));
	QCOMPARE(dlg->paramBox->count(), 13);
	QCOMPARE(dlg->getKeyJob().toString(), QString("SLH-DSA-SHA2-128s"));
#endif

	/* Classic algorithms keep one entry and no parameter box */
	dlg->keyType->setCurrentIndex(dlg->keyType->findText("RSA"));
	QCOMPARE(dlg->paramBox->isVisible(), false);
	QCOMPARE(dlg->paramLabel->isVisible(), false);
#endif
	dlg->accept();
	delete dlg;
}

#ifdef MOCK_PKCS11
void test_main::newKeyPolicy_data()
{
	QTest::addColumn<int>("provider");
	QTest::addColumn<int>("major");
	QTest::addColumn<int>("minor");
	QTest::addColumn<bool>("available");
	QTest::addColumn<bool>("cached");
	QTest::newRow("ykcs11-3.9") << int(PolicyProvider::Ykcs11) << 3 << 9 << false << false;
	QTest::newRow("ykcs11-4.0") << int(PolicyProvider::Ykcs11) << 4 << 0 << true << false;
	QTest::newRow("ykcs11-4.2") << int(PolicyProvider::Ykcs11) << 4 << 2 << true << false;
	QTest::newRow("ykcs11-4.3") << int(PolicyProvider::Ykcs11) << 4 << 3 << true << true;
	QTest::newRow("ykcs11-5.8") << int(PolicyProvider::Ykcs11) << 5 << 8 << true << true;
	QTest::newRow("other-yubico") << int(PolicyProvider::OtherYubico) << 5 << 8 << false << false;
	QTest::newRow("generic") << int(PolicyProvider::Generic) << 5 << 8 << false << false;
	QTest::newRow("info-error") << int(PolicyProvider::InfoError) << 5 << 8 << false << false;
	QTest::newRow("token-error") << int(PolicyProvider::TokenError) << 5 << 8 << false << false;
}

void test_main::newKeyPolicy()
{
	QFETCH(int, provider);
	QFETCH(int, major);
	QFETCH(int, minor);
	QFETCH(bool, available);
	QFETCH(bool, cached);
	policyTrace = {};
	policyTrace.provider = PolicyProvider(provider);
	policyTrace.firmware = {CK_BYTE(major), CK_BYTE(minor)};
	PolicyModule module;
	QVERIFY(module.loaded());
	NewKey dialog(mainwin, "Policy test");
	dialog.show();
	QVERIFY(QTest::qWaitForWindowActive(&dialog));
	const int tokenIndex = policyTokenIndex(dialog);
	if (policyTrace.provider == PolicyProvider::TokenError) {
		QCOMPARE(tokenIndex, -1);
		QVERIFY(!dialog.policyGroup->isVisible());
		QVERIFY(!dialog.getKeyJob().policy.explicitPolicy());
	} else {
		QVERIFY(tokenIndex >= 0);
		dialog.keyType->setCurrentIndex(tokenIndex);
		QCOMPARE(dialog.policyGroup->isVisible(), available);
		QVERIFY(!dialog.getKeyJob().policy.explicitPolicy());
		if (available) {
			QCOMPARE(dialog.pinPolicy->count(), 3);
			QCOMPARE(dialog.touchPolicy->count(), cached ? 4 : 3);
			QCOMPARE(dialog.pinPolicy->currentData().toInt(),
				int(Ykcs11GenerationPolicy::Pin::DeviceDefault));
			QCOMPARE(dialog.touchPolicy->currentData().toInt(),
				int(Ykcs11GenerationPolicy::Touch::DeviceDefault));
			QCOMPARE(dialog.pinPolicy->findData(1), -1); // No PIN Never.
			QCOMPARE(dialog.touchPolicy->findData(
				int(Ykcs11GenerationPolicy::Touch::Cached)) >= 0, cached);
		}
	}
	QVERIFY(noPolicyWrites());
}

void test_main::newKeyPolicySelection()
{
	policyTrace = {};
	PolicyModule module;
	QVERIFY(module.loaded());
	NewKey dialog(mainwin, "Policy test");
	dialog.show();
	QVERIFY(QTest::qWaitForWindowActive(&dialog));
	const int tokenIndex = policyTokenIndex(dialog);
	QVERIFY(tokenIndex >= 0);
	dialog.keyType->setCurrentIndex(tokenIndex);
	QVERIFY(dialog.policyGroup->isVisible());
	const auto pin = Ykcs11GenerationPolicy::Pin::Once;
	const auto touch = Ykcs11GenerationPolicy::Touch::Cached;
	const int pinIndex = dialog.pinPolicy->findData(int(pin));
	const int touchIndex = dialog.touchPolicy->findData(int(touch));
	QVERIFY(pinIndex >= 0);
	QVERIFY(touchIndex >= 0);
	dialog.pinPolicy->setCurrentIndex(pinIndex);
	dialog.touchPolicy->setCurrentIndex(touchIndex);
	keyjob job = dialog.getKeyJob();
	QCOMPARE(int(job.policy.pin), int(pin));
	QCOMPARE(int(job.policy.touch), int(touch));
	QVERIFY(job.toString().startsWith("RSA:"));
	const int alwaysIndex = dialog.pinPolicy->findData(
		int(Ykcs11GenerationPolicy::Pin::Always));
	const int neverIndex = dialog.touchPolicy->findData(
		int(Ykcs11GenerationPolicy::Touch::Never));
	QVERIFY(alwaysIndex >= 0);
	QVERIFY(neverIndex >= 0);
	dialog.pinPolicy->setCurrentIndex(alwaysIndex);
	dialog.touchPolicy->setCurrentIndex(neverIndex);
	job = dialog.getKeyJob();
	QCOMPARE(int(job.policy.pin), int(Ykcs11GenerationPolicy::Pin::Always));
	QCOMPARE(int(job.policy.touch), int(Ykcs11GenerationPolicy::Touch::Never));
	const int touchAlwaysIndex = dialog.touchPolicy->findData(
		int(Ykcs11GenerationPolicy::Touch::Always));
	QVERIFY(touchAlwaysIndex >= 0);
	dialog.touchPolicy->setCurrentIndex(touchAlwaysIndex);
	QCOMPARE(int(dialog.getKeyJob().policy.touch),
		int(Ykcs11GenerationPolicy::Touch::Always));
	dialog.keyType->setCurrentIndex(0);
	QVERIFY(!dialog.policyGroup->isVisible());
	QVERIFY(!dialog.getKeyJob().policy.explicitPolicy());
	dialog.keyType->setCurrentIndex(tokenIndex);
	QCOMPARE(dialog.pinPolicy->currentData().toInt(),
		int(Ykcs11GenerationPolicy::Pin::DeviceDefault));
	QCOMPARE(dialog.touchPolicy->currentData().toInt(),
		int(Ykcs11GenerationPolicy::Touch::DeviceDefault));
	QVERIFY(!dialog.getKeyJob().policy.explicitPolicy());
	dialog.reject();
	NewKey reopened(mainwin, "Policy test");
	reopened.show();
	QVERIFY(QTest::qWaitForWindowActive(&reopened));
	const int reopenedToken = policyTokenIndex(reopened);
	QVERIFY(reopenedToken >= 0);
	reopened.keyType->setCurrentIndex(reopenedToken);
	QVERIFY(!reopened.getKeyJob().policy.explicitPolicy());
	QVERIFY(noPolicyWrites());
}

void test_main::newKeyPolicyRememberDefault()
{
	policyTrace = {};
	PolicyModule module;
	QVERIFY(module.loaded());
	const QString previousDefault = keyjob::defaultjob.toString();
	const QString previousSetting = Settings["defaultkey"];
	NewKey dialog(mainwin, "Policy test");
	dialog.show();
	QVERIFY(QTest::qWaitForWindowActive(&dialog));
	QVERIFY(!dialog.getKeyJob().isToken());
	dialog.rememberDefault->setChecked(true);
	const int tokenIndex = policyTokenIndex(dialog);
	QVERIFY(tokenIndex >= 0);
	dialog.keyType->setCurrentIndex(tokenIndex);
	QVERIFY(!dialog.rememberDefault->isEnabled());
	QVERIFY(dialog.rememberDefault->isChecked());
	QVERIFY(dialog.policyGroup->isVisible());
	const int pinIndex = dialog.pinPolicy->findData(
		int(Ykcs11GenerationPolicy::Pin::Once));
	QVERIFY(pinIndex >= 0);
	dialog.pinPolicy->setCurrentIndex(pinIndex);
	dialog.accept();
	QCOMPARE(keyjob::defaultjob.toString(), previousDefault);
	QCOMPARE(QString(Settings["defaultkey"]), previousSetting);
	QVERIFY(noPolicyWrites());
}
#endif
