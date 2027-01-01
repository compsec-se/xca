/* Exercise token key operations without a smart card or a real provider. */
#include <QApplication>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QIcon>
#include <QLabel>
#include <QPushButton>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <cstring>
#include <openssl/evp.h>

#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/pki_scard.h"
#include "widgets/XcaWarning.h"
#include "PwDialogMock.h"
#include "MockPkcs11.h"

#include <memory>
#include <QPointer>
#include "lib/pki_x509.h"
#include "widgets/ImportMulti.h"
#include "ui_ImportMulti.h"

char segv_data[1024];

enum SlotChoice { AutomaticId, RejectSlot, Confirm9a, Confirm9c, Confirm82, Confirm95 };
Q_DECLARE_METATYPE(SlotChoice)

enum DialogAction { Escape, Close, NoChoice, MissingId, SameText, ShortList };
Q_DECLARE_METATYPE(DialogAction)

struct MockObject {
	CK_OBJECT_CLASS type;
	QByteArray id;
	CK_SLOT_ID slot = 1;
	bool token = true;
	CK_KEY_TYPE keyType = CKK_RSA;
};

enum Scenario { Empty, Public, Private, Certificate, SessionCertificate,
	PrivateAfterLogin, ChangedWhileAuthorized, TokenChanged, TokenRemoved, LoginError,
	InitError, FindError, FinalError, ErrorAfterLogin,
	MixedObjects, DuplicateKeys, AttributeError, BadLength,
	OpenError, WrongToken, ChangedDuringSearch };
Q_DECLARE_METATYPE(Scenario)

enum CertificateCase { NewCertificate, VisibleCertificate, HiddenCertificate,
	CancelCertificateLogin, CertificateSearchError };
Q_DECLARE_METATYPE(CertificateCase)

static struct {
	int sessions, loginChecks, login, generate, create;
	int readOnly, readWrite, random, destroy;
	bool fixedIds, authorized;
	bool shortList;
	QByteArray publicId, privateId;
	Scenario scenario;
	QList<MockObject> objects;
	QList<CK_OBJECT_HANDLE> matches;
	int searches, classSearches;
	bool active, checkId;
	int certificateLookups, certificateTypedLookups;
	QList<QByteArray> certificateValues;
	CertificateCase certificateCase;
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
		if ((calls.scenario == TokenChanged && calls.login) ||
		    calls.scenario == WrongToken ||
		    (calls.scenario == ChangedDuringSearch && (calls.searches || calls.classSearches)))
			info->serialNumber[0] = '2';
		if (!calls.fixedIds)
			return CKR_OK;
		qstrncpy((char *)info->label, "Lab <A> #12345", sizeof(info->label));
		if (!info->serialNumber[0])
			qstrncpy((char *)info->serialNumber, "12345", sizeof(info->serialNumber));
		qstrncpy((char *)info->manufacturerID, "Yubico (www.yubico.com)",
				sizeof(info->manufacturerID));
		qstrncpy((char *)info->model, calls.shortList ? "YubiKey NEO" : "YubiKey YK5",
				sizeof(info->model));
		return CKR_OK;
	};
	f->C_OpenSession = [](CK_SLOT_ID slot, CK_FLAGS flags, void *, CK_NOTIFY,
				CK_SESSION_HANDLE *session) -> CK_RV {
		if (flags & CKF_RW_SESSION)
			calls.readWrite++;
		else
			calls.readOnly++;
		if (!(flags & CKF_SERIAL_SESSION))
			return CKR_ARGUMENTS_BAD;
		if (calls.scenario == OpenError) {
			// A failed open does not return a usable handle.
			*session = 99;
			return CKR_SESSION_READ_WRITE_SO_EXISTS;
		}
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
		calls.random++;
		return CKR_RANDOM_SEED_NOT_SUPPORTED;
	};
	f->C_GenerateRandom = [](CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) -> CK_RV {
		calls.random++;
		return CKR_RANDOM_NO_RNG;
	};
	f->C_DestroyObject = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE) -> CK_RV {
		calls.destroy++;
		return CKR_FUNCTION_FAILED;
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
		const bool byClass = count == 1 && attrs[0].type == CKA_CLASS;
		if (byClass) {
			++calls.classSearches;
			// Fail after one successful class search to exercise partial results.
			if (calls.scenario == InitError && calls.classSearches == 2)
				return CKR_DEVICE_ERROR;
		}
		calls.checkId = !id.isEmpty();
		if (calls.checkId) {
			calls.searches++;
			if (calls.scenario == InitError ||
			    (calls.scenario == ErrorAfterLogin && calls.login))
				return CKR_DEVICE_ERROR;
		}
		calls.active = true;
		calls.matches.clear();
		for (int index = 0; index < calls.objects.size(); ++index) {
			const auto &obj = calls.objects.at(index);
			if (obj.slot != session || (!byClass && obj.id != id))
				continue;
			bool match = true;
			for (CK_ULONG i = 0; i < count; ++i) {
				if (attrs[i].type == CKA_CLASS)
					match &= obj.type == *static_cast<CK_OBJECT_CLASS *>(attrs[i].pValue);
				if (attrs[i].type == CKA_TOKEN)
					match &= obj.token == *static_cast<CK_BBOOL *>(attrs[i].pValue);
			}
			if (match)
				calls.matches.append(index + 1);
		}
		bool certificateClass = false, certificateType = false;
		QByteArray certificateValue;
		bool hasCertificateValue = false;
		for (CK_ULONG i = 0; i < count; ++i) {
			if (attrs[i].type == CKA_CLASS)
				certificateClass = *static_cast<CK_OBJECT_CLASS *>(attrs[i].pValue) ==
					CKO_CERTIFICATE;
			if (attrs[i].type == CKA_CERTIFICATE_TYPE)
				certificateType = attrs[i].ulValueLen == sizeof(CK_CERTIFICATE_TYPE) &&
					*static_cast<CK_CERTIFICATE_TYPE *>(attrs[i].pValue) == CKC_X_509;
			if (attrs[i].type == CKA_VALUE) {
				hasCertificateValue = true;
				certificateValue = QByteArray(static_cast<const char *>(attrs[i].pValue),
					int(attrs[i].ulValueLen));
			}
		}
		if (certificateClass && hasCertificateValue) {
			calls.certificateLookups++;
			calls.certificateTypedLookups += int(certificateType);
			calls.certificateValues.append(certificateValue);
			if (calls.certificateCase == VisibleCertificate ||
			    (calls.certificateCase == HiddenCertificate && calls.authorized))
				calls.matches.append(0xCA);
		}
		return CKR_OK;
	};
	f->C_FindObjects = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR objects,
				CK_ULONG max, CK_ULONG_PTR count) -> CK_RV {
		if (!calls.active)
			return CKR_OPERATION_NOT_INITIALIZED;
		if (calls.certificateCase == CertificateSearchError &&
		    calls.certificateLookups == 2)
			return CKR_DEVICE_ERROR;
		if (calls.checkId && calls.scenario == FindError)
			return CKR_DEVICE_ERROR;
		*count = 0;
		while (!calls.matches.isEmpty() && *count < max)
			objects[(*count)++] = calls.matches.takeFirst();
		return CKR_OK;
	};
	f->C_FindObjectsFinal = [](CK_SESSION_HANDLE) -> CK_RV {
		calls.active = false;
		return calls.checkId && calls.scenario == FinalError ?
			CKR_DEVICE_ERROR : CKR_OK;
	};
	f->C_GetAttributeValue = [](CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle,
				CK_ATTRIBUTE_PTR attr, CK_ULONG count) -> CK_RV {
		if (!handle || handle > CK_ULONG(calls.objects.size()))
			return CKR_OBJECT_HANDLE_INVALID;
		const auto &obj = calls.objects.at(handle - 1);
		if (obj.slot != session)
			return CKR_OBJECT_HANDLE_INVALID;
		if (count != 1 || calls.scenario == AttributeError)
			return CKR_ATTRIBUTE_TYPE_INVALID;
		if (attr->type == CKA_ID) {
			const CK_ULONG size = obj.id.size();
			if (attr->pValue && attr->ulValueLen < size)
				return CKR_BUFFER_TOO_SMALL;
			if (attr->pValue)
				std::memcpy(attr->pValue, obj.id.constData(), size);
			attr->ulValueLen = size;
			return CKR_OK;
		}
		auto read = [attr](auto value) -> CK_RV {
			if (attr->pValue && attr->ulValueLen < sizeof(value))
				return CKR_BUFFER_TOO_SMALL;
			if (attr->pValue)
				std::memcpy(attr->pValue, &value, sizeof(value));
			attr->ulValueLen = calls.scenario == BadLength ? 0 : sizeof(value);
			return CKR_OK;
		};
		if (attr->type == CKA_TOKEN)
			return read(CK_BBOOL(obj.token));
		if (attr->type == CKA_KEY_TYPE && obj.type != CKO_CERTIFICATE)
			return read(obj.keyType);
		return CKR_ATTRIBUTE_TYPE_INVALID;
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
	int confirmations = 0;
	QList<bool> answers;
	bool yesno(const QString &) override
	{
		return answers.value(confirmations++, false);
	}
	void error(const QString &msg) override { errors << msg; }
	void information(const QString &msg) override { notices << msg; }
	void warning(const QString &msg) override { notices << msg; }
};

class CopyFixture : public pki_scard
{
public:
	CopyFixture(const QString &id = {}) : pki_scard("copy")
	{
		object_id = id;
		/* store_token reads the RSA parameters from the member key. */
		EVP_PKEY_free(key);
		key = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", size_t(2048));
	}
};

enum class DeleteCase { Decline, CancelPin, NoMatch, SearchError, LoginError,
			DestroyError, PartialError, Success };
Q_DECLARE_METATYPE(DeleteCase)

enum class DeleteAction { Return, Enter, Escape, Close, No, Yes, KeyboardYes };
Q_DECLARE_METATYPE(DeleteAction)

static struct {
	DeleteCase scenario;
	CK_OBJECT_HANDLE match;
	QList<CK_OBJECT_HANDLE> attempts;
	CK_TOKEN_INFO token;
	QStringList questions;
} removal;

static void installDeletionMock(CK_FUNCTION_LIST *f)
{
	installMock(f);
	f->C_GetInfo = [](CK_INFO *info) -> CK_RV {
		*info = {};
		return CKR_OK;
	};
	f->C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_ULONG) -> CK_RV {
		calls.login++;
		return removal.scenario == DeleteCase::LoginError ? CKR_FUNCTION_FAILED : CKR_OK;
	};
	f->C_FindObjectsInit = [](CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR attrs,
				CK_ULONG count) -> CK_RV {
		if (removal.scenario == DeleteCase::SearchError)
			return CKR_DEVICE_ERROR;
		// Use the object class as the mock handle, one match per class.
		removal.match = 0;
		if (removal.scenario == DeleteCase::NoMatch)
			return CKR_OK;
		for (CK_ULONG i = 0; i < count; ++i)
			if (attrs[i].type == CKA_CLASS)
				removal.match = *static_cast<CK_OBJECT_CLASS *>(attrs[i].pValue);
		return CKR_OK;
	};
	f->C_FindObjects = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR objects,
				CK_ULONG maxCount, CK_ULONG_PTR count) -> CK_RV {
		*count = maxCount && removal.match ? 1 : 0;
		if (*count)
			objects[0] = removal.match;
		removal.match = 0;
		return CKR_OK;
	};
	f->C_DestroyObject = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE obj) -> CK_RV {
		removal.attempts << obj;
		if (removal.scenario == DeleteCase::DestroyError ||
		    (removal.scenario == DeleteCase::PartialError && obj == CKO_PUBLIC_KEY))
			return CKR_FUNCTION_FAILED;
		return CKR_OK;
	};
}

class test_token : public QObject
{
	Q_OBJECT
	QTemporaryDir dir;
	PwDialogMock *passwords = new PwDialogMock;
	QPointer<Notifications> messages = new Notifications;
	QList<DeleteAction> actions;

	static void chooseSlot(QObject *observer, const QString &label, bool reject,
				bool &shown, Scenario scenario = Empty)
	{
		QTimer::singleShot(0, observer, [label, reject, &shown, scenario]() {
			auto *dlg = qobject_cast<QDialog *>(QApplication::activeModalWidget());
			if (!dlg)
				return;
			auto *box = dlg->findChild<QComboBox *>("tokenBox");
			auto *buttons = dlg->findChild<QDialogButtonBox *>();
			auto *ok = buttons ? buttons->button(QDialogButtonBox::Ok) : nullptr;
			if (!box || !ok) {
				dlg->reject();
				return;
			}
			box->setCurrentIndex(box->findText(label, Qt::MatchStartsWith));
			shown = box->currentIndex() > 0 && ok->isEnabled();
			// Inject failures only after the selector has populated its list.
			calls.scenario = scenario;
			if (reject || !shown)
				dlg->reject();
			else
				ok->click();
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

private:
	void setupDeletion(CK_FUNCTION_LIST *f, DeleteCase scenario)
	{
		installDeletionMock(f);
		calls = {};
		removal = {};
		removal.scenario = scenario;
		messages->errors.clear();
		messages->notices.clear();
		messages->confirmations = 0;
		messages->answers = {scenario != DeleteCase::Decline};
		auto result = scenario == DeleteCase::CancelPin ? pw_cancel : pw_ok;
		passwords->setExpectations({new pw_expect("mock", result)});
	}

	void addDeletionItem(ImportMulti &dialog, bool certificate, const QString &id = "1234")
	{
		auto key = std::make_unique<CopyFixture>(id);
		QVERIFY(key->getPubKey());
		if (!certificate) {
			dialog.addItem(key.release());
			return;
		}
		auto cert = std::make_unique<pki_x509>("test");
		X509 *x = cert->getCert();
		QVERIFY(X509_set_pubkey(x, key->getPubKey()));
		QVERIFY(X509_gmtime_adj(X509_getm_notBefore(x), 0));
		QVERIFY(X509_gmtime_adj(X509_getm_notAfter(x), 3600));
		QVERIFY(X509_sign(x, key->getPubKey(), EVP_sha256()) > 0);
		dialog.addItem(cert.release());
	}

	void answerDeletion(QMessageBox *box)
	{
		// A failed assertion or an ignored key must not block the modal loop.
		QTimer::singleShot(1500, box, [box]() {
			box->reject();
			QFAIL("Token deletion question did not close");
		});
		QVERIFY(!actions.isEmpty());
		auto *no = box->button(QMessageBox::No);
		auto *yes = box->button(QMessageBox::Yes);
		auto *focus = box->focusWidget();
		QVERIFY(no && yes);
		QVERIFY(box->defaultButton() == no);
		QVERIFY(focus == no);
		QVERIFY(box->escapeButton() == no);
		QCOMPARE(box->textFormat(), Qt::PlainText);
		removal.questions << box->text();
		switch (actions.takeFirst()) {
		case DeleteAction::Return:
			QTest::keyClick(focus, Qt::Key_Return);
			break;
		case DeleteAction::Enter:
			QTest::keyClick(focus, Qt::Key_Enter, Qt::KeypadModifier);
			break;
		case DeleteAction::Escape:
			QTest::keyClick(focus, Qt::Key_Escape);
			break;
		case DeleteAction::Close:
			box->close();
			break;
		case DeleteAction::No:
			no->click();
			break;
		case DeleteAction::Yes:
			yes->click();
			break;
		case DeleteAction::KeyboardYes:
			yes->setFocus(Qt::TabFocusReason);
			QCOMPARE(box->focusWidget(), yes);
			QTest::keyClick(yes, Qt::Key_Space);
			break;
		}
	}

	bool eventFilter(QObject *obj, QEvent *event) override
	{
		auto *box = qobject_cast<QMessageBox *>(obj);
		if (box && event->type() == QEvent::Polish)
			box->setAttribute(Qt::WA_DontShowOnScreen);
		if (box && event->type() == QEvent::Show)
			QTimer::singleShot(0, box, [this, box]() { answerDeletion(box); });
		return false;
	}

	void clickDelete(QPushButton *button, const QList<DeleteAction> &answers)
	{
		actions = answers;
		// setGui owns and deletes the previous handler.
		xcaWarning::setGui(new xcaWarningGui);
		qApp->installEventFilter(this);
		button->click();
		qApp->removeEventFilter(this);
		messages = new Notifications;
		xcaWarning::setGui(messages);
		QVERIFY(actions.isEmpty());
	}

private slots:
	void deletion_data()
	{
		QTest::addColumn<bool>("certificate");
		QTest::addColumn<DeleteCase>("scenario");
		for (bool cert : {false, true}) {
			QByteArray prefix = cert ? "cert-" : "key-";
			QTest::newRow(prefix + "decline") << cert << DeleteCase::Decline;
			QTest::newRow(prefix + "cancel-pin") << cert << DeleteCase::CancelPin;
			QTest::newRow(prefix + "no-match") << cert << DeleteCase::NoMatch;
			QTest::newRow(prefix + "search-error") << cert << DeleteCase::SearchError;
			QTest::newRow(prefix + "login-error") << cert << DeleteCase::LoginError;
			QTest::newRow(prefix + "destroy-error") << cert << DeleteCase::DestroyError;
			QTest::newRow(prefix + "success") << cert << DeleteCase::Success;
		}
		QTest::newRow("key-partial-error") << false << DeleteCase::PartialError;
	}

	void deletion()
	{
		QFETCH(bool, certificate);
		QFETCH(DeleteCase, scenario);
		MockPkcs11 module;
		QVERIFY(module.isLoaded());
		setupDeletion(module.ptr(), scenario);

		ImportMulti dialog(nullptr);
		dialog.tokenInfo(slotid(&module, 1));
		auto *list = dialog.findChild<QListView *>("listView");
		auto *button = dialog.findChild<QPushButton *>("deleteToken");
		QVERIFY(list && button);
		addDeletionItem(dialog, certificate);
		QCOMPARE(dialog.entries(), 1);
		list->setCurrentIndex(list->model()->index(0, 0));
		QPointer<pki_base> item = db_base::fromIndex(list->currentIndex());
		QVERIFY(item);
		button->click();

		// Certificates are looked up before confirmation, keys after login.
		const bool lookupFailed = scenario == DeleteCase::NoMatch ||
					  scenario == DeleteCase::SearchError;
		const bool prompt = !certificate || !lookupFailed;
		const bool login = prompt && scenario != DeleteCase::Decline;
		const bool success = scenario == DeleteCase::Success;
		const bool destroyError = scenario == DeleteCase::DestroyError ||
					  scenario == DeleteCase::PartialError;
		QCOMPARE(messages->confirmations, int(prompt));
		QCOMPARE(calls.loginChecks, int(login));
		QCOMPARE(passwords->expect_idx, int(login));
		QCOMPARE(calls.login, int(login && scenario != DeleteCase::CancelPin));
		QCOMPARE(calls.sessions, 0);
		QList<CK_OBJECT_HANDLE> expected;
		if (destroyError || success) {
			expected << (certificate ? CKO_CERTIFICATE : CKO_PRIVATE_KEY);
			if (!certificate && scenario != DeleteCase::DestroyError)
				expected << CKO_PUBLIC_KEY;
		}
		QCOMPARE(removal.attempts, expected);
		if (scenario == DeleteCase::SearchError)
			QVERIFY(messages->errors.join(" ").contains("C_FindObjectsInit"));
		else if (scenario == DeleteCase::LoginError)
			QVERIFY(messages->errors.join(" ").contains("C_Login"));
		else if (destroyError)
			QVERIFY(messages->errors.join(" ").contains("C_DestroyObject"));
		else
			QVERIFY(messages->errors.isEmpty());
		QVERIFY(messages->notices.isEmpty());
		QCOMPARE(list->model()->rowCount(), success ? 0 : 1);
		QCOMPARE(item.isNull(), success);
	}

	void deleteDialog_data()
	{
		using Action = DeleteAction;
		QTest::addColumn<bool>("certificate");
		QTest::addColumn<Action>("action");
		QTest::addColumn<bool>("authorized");
		for (bool cert : {false, true}) {
			QByteArray prefix = cert ? "cert-" : "key-";
			QTest::newRow(prefix + "return") << cert << Action::Return << false;
			QTest::newRow(prefix + "enter") << cert << Action::Enter << false;
			QTest::newRow(prefix + "escape") << cert << Action::Escape << false;
			QTest::newRow(prefix + "close") << cert << Action::Close << false;
			QTest::newRow(prefix + "no") << cert << Action::No << false;
			QTest::newRow(prefix + "yes") << cert << Action::Yes << false;
			QTest::newRow(prefix + "keyboard-yes") << cert << Action::KeyboardYes << false;
			QTest::newRow(prefix + "return-so") << cert << Action::Return << true;
			QTest::newRow(prefix + "yes-so") << cert << Action::Yes << true;
		}
	}

	void deleteDialog()
	{
		QFETCH(bool, certificate);
		QFETCH(DeleteAction, action);
		QFETCH(bool, authorized);
		MockPkcs11 module;
		QVERIFY(module.isLoaded());
		setupDeletion(module.ptr(), DeleteCase::Success);
		// The fixed-ID mock supports a session already logged in as SO.
		calls.fixedIds = authorized;
		calls.authorized = authorized;

		ImportMulti dialog(nullptr);
		dialog.tokenInfo(slotid(&module, 1));
		auto *list = dialog.findChild<QListView *>("listView");
		auto *button = dialog.findChild<QPushButton *>("deleteToken");
		QVERIFY(list && button);
		addDeletionItem(dialog, certificate);
		QCOMPARE(dialog.entries(), 1);
		list->setCurrentIndex(list->model()->index(0, 0));
		QPointer<pki_base> item = db_base::fromIndex(list->currentIndex());
		QVERIFY(item);

		clickDelete(button, {action});
		const bool approved = action == DeleteAction::Yes ||
				      action == DeleteAction::KeyboardYes;
		QCOMPARE(calls.sessions, 0);
		QList<CK_OBJECT_HANDLE> expected;
		if (approved && certificate)
			expected << CKO_CERTIFICATE;
		else if (approved)
			expected << CKO_PRIVATE_KEY << CKO_PUBLIC_KEY;
		QCOMPARE(removal.attempts, expected);
		QCOMPARE(calls.loginChecks, int(approved));
		QCOMPARE(passwords->expect_idx, int(approved && !authorized));
		QCOMPARE(calls.login, int(approved && !authorized));
		QCOMPARE(list->model()->rowCount(), approved ? 0 : 1);
		QCOMPARE(item.isNull(), approved);
		if (!approved)
			QCOMPARE(db_base::fromIndex(list->currentIndex()), item.data());
	}

	void deletionText_data()
	{
		QTest::addColumn<bool>("certificate");
		QTest::addColumn<QByteArray>("label");
		QTest::addColumn<QByteArray>("model");
		QTest::addColumn<QByteArray>("serial");
		QTest::addColumn<QString>("token");
		QTest::addColumn<QString>("name");
		QTest::addColumn<QString>("id");
		QTest::addColumn<QString>("entry");
		for (bool cert : {false, true}) {
			auto row = [cert](const char *tag, const char *label, const char *model,
					const char *serial, const char *token, const char *name,
					const char *id, const char *entry) {
				QByteArray prefix = cert ? "cert-" : "key-";
				QTest::newRow(prefix + tag) << cert << QByteArray(label)
					<< QByteArray(model) << QByteArray(serial) << QString(token)
					<< QString::fromUtf8(name) << QString(id) << QString::fromUtf8(entry);
			};
			const char *archive = cert ? "Certificate for Archive" : "Public key for Archive";
			row("embedded", "Lab #42", "Card", "42", "Lab #42 (Card)",
				archive, "05", archive);
			row("distinct", "Lab", "Card", "420", "Lab (Card) #420",
				"Database alias", "000aff", "Database alias");
			row("similar", "Lab", "Card", "421", "Lab (Card) #421",
				"Database alias", "000aff", "Database alias");
			row("partial", "Lab #420", "Card", "42", "Lab #420 (Card) #42",
				"Archive", "", "Archive");
			row("model-number", "Lab", "Card 42", "42", "Lab (Card 42) #42",
				"Archive", "06", "Archive");
			row("same-model", "Card", "Card", "", "Card",
				"Archive", "07", "Archive");
			row("literal", "Lab <%2> #A+B", "", "A+B", "Lab <%2> #A+B",
				"Café\r\n<b>%1 %2</b>", "00", "Café <b>%1 %2</b>");
			row("empty", "", "", "", "Unnamed token", " \n ", "0005",
				cert ? "Unnamed certificate" : "Unnamed key");
		}
	}

	void deletionText()
	{
		QFETCH(bool, certificate);
		QFETCH(QByteArray, label);
		QFETCH(QByteArray, model);
		QFETCH(QByteArray, serial);
		QFETCH(QString, token);
		QFETCH(QString, name);
		QFETCH(QString, id);
		QFETCH(QString, entry);
		MockPkcs11 module;
		QVERIFY(module.isLoaded());
		setupDeletion(module.ptr(), DeleteCase::Success);
		auto &info = removal.token;
		qstrncpy((char *)info.label, label.constData(), sizeof(info.label));
		qstrncpy((char *)info.model, model.constData(), sizeof(info.model));
		qstrncpy((char *)info.serialNumber, serial.constData(), sizeof(info.serialNumber));
		module.ptr()->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *out) -> CK_RV {
			*out = removal.token;
			return CKR_OK;
		};

		ImportMulti dialog(nullptr);
		dialog.tokenInfo(slotid(&module, 1));
		auto *list = dialog.findChild<QListView *>("listView");
		auto *button = dialog.findChild<QPushButton *>("deleteToken");
		QVERIFY(list && button);
		addDeletionItem(dialog, certificate, id);
		QCOMPARE(dialog.entries(), 1);
		list->setCurrentIndex(list->model()->index(0, 0));
		QPointer<pki_base> item = db_base::fromIndex(list->currentIndex());
		QVERIFY(item);
		item->setIntName(name);
		clickDelete(button, {DeleteAction::No});
		QVERIFY(item);
		QCOMPARE(db_base::fromIndex(list->currentIndex()), item.data());
		QCOMPARE(item->getIntName(), name);
		if (!certificate)
			QCOMPARE(static_cast<pki_scard *>(item.data())->getId(), id);
		QCOMPARE(calls.sessions, 0);
		QCOMPARE(calls.loginChecks, 0);
		QCOMPARE(passwords->expect_idx, 0);
		QCOMPARE(calls.login, 0);
		QVERIFY(removal.attempts.isEmpty());
		QCOMPARE(removal.questions.size(), 1);
		const auto parts = removal.questions.first().split("\n\n");
		QCOMPARE(parts.size(), 3);
		const QString action = certificate
			? "Delete all matching copies of this certificate"
			: "Delete all matching private and public keys";
		QCOMPARE(parts[0], action + " from token '" + token + "'?");
		if (!certificate && !id.isEmpty())
			entry += " (CKA_ID " + id.toUpper() + ")";
		QCOMPARE(parts[1], "Selected entry\n" + entry);
		if (certificate)
			QVERIFY(parts[2].contains("irreversible"));
		else
			QVERIFY(parts[2].contains("permanently lose access to the private key"));
	}

	void mixedDeletion_data()
	{
		QTest::addColumn<bool>("interactive");
		QTest::addColumn<bool>("approveFirst");
		QTest::newRow("mock") << false << false;
		QTest::newRow("return-yes") << true << false;
		QTest::newRow("yes-return") << true << true;
	}

	void mixedDeletion()
	{
		QFETCH(bool, interactive);
		QFETCH(bool, approveFirst);
		MockPkcs11 module;
		QVERIFY(module.isLoaded());
		setupDeletion(module.ptr(), DeleteCase::Success);
		ImportMulti dialog(nullptr);
		dialog.tokenInfo(slotid(&module, 1));
		dialog.addItem(new CopyFixture("1234"));
		dialog.addItem(new CopyFixture("5678"));
		auto *list = dialog.findChild<QListView *>("listView");
		QVERIFY(list);
		list->setCurrentIndex(list->model()->index(0, 0));
		list->selectionModel()->select(list->model()->index(1, 0), QItemSelectionModel::Select);
		const auto selected = list->selectionModel()->selectedIndexes();
		QCOMPARE(selected.size(), 2);
		QPointer<pki_base> kept = db_base::fromIndex(selected.at(approveFirst ? 1 : 0));
		QPointer<pki_base> removed = db_base::fromIndex(selected.at(approveFirst ? 0 : 1));
		QVERIFY(kept && removed);
		auto *button = dialog.findChild<QPushButton *>("deleteToken");
		QVERIFY(button);
		if (!interactive) {
			messages->answers = {false, true};
			button->click();
			QCOMPARE(messages->confirmations, 2);
			QVERIFY(messages->errors.isEmpty());
		} else if (approveFirst) {
			clickDelete(button, {DeleteAction::Yes, DeleteAction::Return});
		} else {
			clickDelete(button, {DeleteAction::Return, DeleteAction::Yes});
		}
		QCOMPARE(calls.loginChecks, 1);
		QCOMPARE(passwords->expect_idx, 1);
		QCOMPARE(calls.login, 1);
		QCOMPARE(calls.sessions, 0);
		const QList<CK_OBJECT_HANDLE> expected = {CKO_PRIVATE_KEY, CKO_PUBLIC_KEY};
		QCOMPARE(removal.attempts, expected);
		QVERIFY(kept && !removed);
		QCOMPARE(list->model()->rowCount(), 1);
		QCOMPARE(db_base::fromIndex(list->model()->index(0, 0)), kept.data());
	}

	void certificateDuplicate_data()
	{
		QTest::addColumn<CertificateCase>("presence");
		QTest::newRow("visible-before-login") << VisibleCertificate;
		QTest::newRow("visible-after-login") << HiddenCertificate;
		QTest::newRow("new-certificate") << NewCertificate;
		QTest::newRow("cancel-login") << CancelCertificateLogin;
		QTest::newRow("post-login-search-error") << CertificateSearchError;
	}

	void certificateDuplicate()
	{
		QFETCH(CertificateCase, presence);
		QVERIFY(!pkcs11::libraries.loaded());
		pkcs11::libraries.add_lib(MOCK_PKCS11);
		auto cleanup = qScopeGuard([] { pkcs11::libraries.remove_libs(); });
		auto *module = pkcs11::libraries.libByModelIndex(
			pkcs11::libraries.index(0, 0));
		QVERIFY(module && module->isLoaded());
		installMock(module->ptr());
		module->ptr()->C_GetSlotList = [](CK_BBOOL, CK_SLOT_ID_PTR ids,
						CK_ULONG_PTR count) -> CK_RV {
			if (ids)
				ids[0] = 1;
			*count = 1;
			return CKR_OK;
		};
		calls = {};
		calls.certificateCase = presence;
		messages->notices.clear();
		passwords->setExpectations({new pw_expect("mock",
			presence == CancelCertificateLogin ? pw_cancel : pw_ok)});

		CopyFixture key;
		pki_x509 cert("test certificate");
		cert.setPubKey(&key);
		X509 *x = cert.getCert();
		QVERIFY(X509_gmtime_adj(X509_getm_notBefore(x), 0));
		QVERIFY(X509_gmtime_adj(X509_getm_notAfter(x), 3600));
		QVERIFY(X509_sign(x, key.getPubKey(), EVP_sha256()) > 0);
		QString failure;
		try {
			cert.store_token(true);
		} catch (const errorEx &err) {
			failure = err.getString();
		}

		if (presence == CertificateSearchError)
			QVERIFY(failure.contains("C_FindObjects"));
		else
			QVERIFY2(failure.isEmpty(), qPrintable(failure));
		const int expectedLookups = presence == VisibleCertificate ||
			presence == CancelCertificateLogin ? 1 : 2;
		QCOMPARE(calls.certificateLookups, expectedLookups);
		QCOMPARE(calls.certificateTypedLookups, expectedLookups);
		QCOMPARE(calls.certificateValues.size(), expectedLookups);
		const QByteArray certDer = cert.i2d();
		for (const auto &queriedValue : calls.certificateValues)
			QCOMPARE(queriedValue, certDer);
		QCOMPARE(calls.login,
			presence == VisibleCertificate || presence == CancelCertificateLogin ? 0 : 1);
		QCOMPARE(calls.create, presence == NewCertificate ? 1 : 0);
		QCOMPARE(calls.sessions, 0);
		QVERIFY(!calls.active);
		QCOMPARE(calls.destroy, 0);
		QCOMPARE(calls.generate, 0);
		QCOMPARE(messages->notices.size(),
			presence == VisibleCertificate || presence == HiddenCertificate ? 1 : 0);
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
		MockPkcs11 module;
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
		if (!calls.fixedIds) {
			QCOMPARE(calls.searches, 1); // findUniqueID only
			QCOMPARE(calls.readOnly, 0);
		}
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

	void tokenName_data()
	{
		QTest::addColumn<QByteArray>("label");
		QTest::addColumn<QByteArray>("model");
		QTest::addColumn<QByteArray>("serial");
		QTest::addColumn<QByteArray>("manufacturer");
		QTest::addColumn<QString>("expected");
		auto row = [](const char *name, const char *label, const char *model,
				const char *serial, const char *expected, const char *manufacturer = "Example") {
			QTest::newRow(name) << QByteArray(label) << QByteArray(model)
				<< QByteArray(serial) << QByteArray(manufacturer) << QString(expected);
		};
		row("all", "Lab", "Card", "42", "Lab (Card) #42");
		row("embedded", "Lab #42", "Card", "42", "Lab #42 (Card)");
		row("partial", "Lab #420", "Card", "42", "Lab #420 (Card) #42");
		row("model-number", "Lab", "Card 42", "42", "Lab (Card 42) #42");
		row("literal", "Lab #A+B", "Card", "A+B", "Lab #A+B (Card)");
		row("same-model", "Card", "Card", "", "Card");
		row("no-label", "", "Card", "42", "Card #42");
		row("no-model", "Lab", "", "", "Lab");
		row("manufacturer", "", "", "", "Example");
		row("unnamed", "", "", "", "Unnamed token", "");
	}

	void tokenName()
	{
		QFETCH(QByteArray, label);
		QFETCH(QByteArray, model);
		QFETCH(QByteArray, serial);
		QFETCH(QByteArray, manufacturer);
		QFETCH(QString, expected);
		CK_TOKEN_INFO info{};
		qstrncpy((char *)info.label, label.constData(), sizeof(info.label));
		qstrncpy((char *)info.model, model.constData(), sizeof(info.model));
		qstrncpy((char *)info.serialNumber, serial.constData(), sizeof(info.serialNumber));
		qstrncpy((char *)info.manufacturerID, manufacturer.constData(), sizeof(info.manufacturerID));
		QCOMPARE(tkInfo(&info).displayName(), expected);
	}

	void slotDialog_data()
	{
		QTest::addColumn<DialogAction>("action");
		QTest::newRow("escape") << Escape;
		QTest::newRow("close") << Close;
		QTest::newRow("no-choice") << NoChoice;
		QTest::newRow("missing-id") << MissingId;
		QTest::newRow("same-text") << SameText;
		QTest::newRow("four-slots") << ShortList;
	}

	void slotDialog()
	{
		QFETCH(DialogAction, action);
		MockPkcs11 module;
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		calls = {};
		calls.fixedIds = calls.authorized = true;
		calls.shortList = action == ShortList;
		messages->errors.clear();
		QObject observer;
		bool initial = false, token = false, choices = false;
		QTimer::singleShot(0, &observer, [&]() {
			auto *dlg = qobject_cast<QDialog *>(QApplication::activeModalWidget());
			if (!dlg)
				return;
			auto *box = dlg->findChild<QComboBox *>("tokenBox");
			auto *buttons = dlg->findChild<QDialogButtonBox *>();
			auto *ok = buttons ? buttons->button(QDialogButtonBox::Ok) : nullptr;
			if (!box || !ok) {
				dlg->reject();
				return;
			}
			initial = !ok->isEnabled() && !box->currentData().isValid();
			const QString model = calls.shortList ? "YubiKey NEO" : "YubiKey YK5";
			for (auto *label : dlg->findChildren<QLabel *>())
				if (label->text() == "Lab <A> #12345 (" + model + ")")
					token = label->textFormat() == Qt::PlainText;
			const int count = calls.shortList ? 4 : 24;
			choices = box->count() == count + 1 &&
				box->findText("f9:", Qt::MatchStartsWith) < 0;
			for (int i = 1; i <= count; ++i) {
				const QByteArray id(1, char(i));
				choices &= box->itemData(i).toByteArray() == id &&
					box->itemText(i).endsWith(QString("(CKA_ID %1)").arg(
						QString::fromLatin1(id.toHex().toUpper())));
			}
			if (action == ShortList || action == NoChoice) {
				dlg->accept(); // Even programmatic acceptance must require an ID.
				return;
			}
			box->setCurrentIndex(5);
			if (action == Escape)
				QTest::keyClick(dlg, Qt::Key_Escape);
			else if (action == Close)
				dlg->close();
			else {
				if (action == MissingId)
					box->setItemData(5, QByteArray());
				if (action == SameText)
					box->setItemText(5, box->itemText(1));
				dlg->accept();
			}
		});
		keyjob job("RSA:3072");
		job.slot = slotid(&module, 1);
		QVERIFY(!Database.model<db_key>()->newKey(job, "test"));
		QVERIFY(initial);
		QVERIFY(token);
		QVERIFY(choices);
		QCOMPARE(calls.sessions, 0);
		QCOMPARE(calls.login, 0);
		QCOMPARE(calls.loginChecks, int(action == SameText));
		QCOMPARE(calls.generate, int(action == SameText));
		if (action == SameText) {
			QCOMPARE(calls.publicId, QByteArray(1, 5));
			QCOMPARE(calls.privateId, calls.publicId);
		} else {
			QVERIFY(messages->errors.isEmpty());
		}
	}

	void binaryId()
	{
		MockPkcs11 module;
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
			row("public", Public, "key at 82: Retired Key 1 (CKA_ID 05)");
			row("private", Private, "key at 82: Retired Key 1 (CKA_ID 05)");
			row("certificate", Certificate, "certificate at 82: Retired Key 1 (CKA_ID 05)");
			row("session-cert", SessionCertificate, "session certificate");
			row("after-login", PrivateAfterLogin, "82: Retired Key 1 (CKA_ID 05)", true);
			row("authorized", ChangedWhileAuthorized, "82: Retired Key 1 (CKA_ID 05)");
			row("swapped-after-preview", WrongToken, "token has changed");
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
		MockPkcs11 module;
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
		if (scenario == WrongToken) {
			QVERIFY(calls.readOnly > 0);
			QCOMPARE(calls.random, 0);
			QCOMPARE(calls.destroy, 0);
		}
		QCOMPARE(passwords->expect_idx, int(login));
		QVERIFY2(failure.contains(error), qPrintable(failure));
		QVERIFY(!failure.contains("12345"));
		if (scenario == SessionCertificate)
			QVERIFY(failure.contains("82: Retired Key 1 (CKA_ID 05)"));
		QCOMPARE(done, 0);
		QVERIFY(keys->getAllKeys().isEmpty());
		QVERIFY(messages->notices.isEmpty());
		if (scenario == Empty) {
			QCOMPARE(calls.publicId, id);
			QCOMPARE(calls.privateId, id);
		}
	}

	void copyRequiresDuplicateCheck()
	{
		MockPkcs11 module;
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		calls = {};
		calls.fixedIds = true;
		calls.scenario = OpenError;
		CopyFixture card;
		QVERIFY(card.getPubKey());
		QObject observer;
		bool shown = false;
		chooseSlot(&observer, "82:", true, shown);
		try {
			card.store_token(slotid(&module, 1), card.getPubKey());
			QFAIL("Copy continued without a duplicate check");
		} catch (const errorEx &err) {
			QVERIFY(err.getString().contains("C_OpenSession"));
		}
		QVERIFY(!shown);
		QCOMPARE(calls.readOnly, 1);
		QCOMPARE(calls.readWrite, 0);
		QCOMPARE(calls.login, 0);
		QCOMPARE(calls.create, 0);
		QCOMPARE(calls.sessions, 0);
	}

	void slotOverview_data()
	{
		QTest::addColumn<bool>("copy");
		QTest::addColumn<bool>("shortList");
		QTest::addColumn<Scenario>("scenario");
		QTest::newRow("four-slots") << false << true << Empty;
		QTest::newRow("retired-slots") << false << false << Empty;
		QTest::newRow("copy") << true << false << Empty;
		QTest::newRow("read-only-session-denied") << false << false << OpenError;
		QTest::newRow("unreadable-id") << false << false << AttributeError;
		QTest::newRow("incomplete-inventory") << false << false << InitError;
		QTest::newRow("changed-token") << false << false << ChangedDuringSearch;
	}

	void slotOverview()
	{
		QFETCH(bool, copy);
		QFETCH(bool, shortList);
		QFETCH(Scenario, scenario);
		MockPkcs11 module;
		installMock(module.ptr());
		calls = {};
		calls.fixedIds = true;
		calls.shortList = shortList;
		calls.scenario = scenario;
		calls.objects = {{CKO_PUBLIC_KEY, QByteArray(1, 1)},
				 {CKO_PRIVATE_KEY, QByteArray(1, 2)},
				 {CKO_CERTIFICATE, QByteArray(1, 3), 1, false},
				 {CKO_PUBLIC_KEY, QByteArray::fromHex("0004")},
				 {CKO_PRIVATE_KEY, QByteArray(1, 4), 2},
				 {CKO_PUBLIC_KEY, QByteArray(1, 5)},
				 {CKO_CERTIFICATE, QByteArray(1, 5)}};
		passwords->setExpectations({});
		bool shown = false;
		QObject observer;
		QTimer::singleShot(0, &observer, [&]() {
			auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
			QVERIFY(dialog);
			QTimer::singleShot(0, dialog, &QDialog::reject);
			auto *box = dialog->findChild<QComboBox *>("tokenBox");
			auto *buttons = dialog->findChild<QDialogButtonBox *>();
			auto *refresh = dialog->findChild<QPushButton *>("refreshDestination");
			QVERIFY(box && buttons && refresh);
			QVERIFY(!buttons->button(QDialogButtonBox::Ok)->isEnabled());
			QCOMPARE(box->currentIndex(), 0);
			QCOMPARE(box->count(), shortList ? 5 : 25);
			QCOMPARE(calls.readOnly, copy ? 2 : 1);
			if (scenario == InitError)
				QCOMPARE(calls.classSearches, 2);
			QCOMPARE(calls.sessions, 0);
			QVERIFY(!calls.active);
			auto status = [box](int i) {
				return box->itemData(i, Qt::ToolTipRole).toString().toLower();
			};
			for (int i = 1; i < box->count(); ++i) {
				QCOMPARE(box->itemData(i).toByteArray(), QByteArray(1, char(i)));
				QVERIFY(!status(i).isEmpty());
				QCOMPARE(box->itemData(i, Qt::AccessibleDescriptionRole).toString().toLower(),
						status(i));
				QVERIFY(!status(i).contains(QRegularExpression("\\b(free|empty|available)\\b")));
				if (scenario != Empty)
					QVERIFY(status(i).contains("unknown"));
			}
			if (scenario == Empty) {
				QCOMPARE(calls.classSearches, 3);
				QCOMPARE(calls.searches, 0);
				QVERIFY(status(1).contains("public"));
				QVERIFY(status(2).contains("private"));
				QVERIFY(status(3).contains("certificate"));
				QVERIFY(status(4).contains("no visible"));
				for (int i = 1; i <= 3; ++i)
					QVERIFY(!box->itemIcon(i).pixmap(16, 16).isNull());
				QVERIFY(box->itemIcon(4).isNull());
				if (!shortList) {
					QVERIFY(status(5).contains("public") && status(5).contains("certificate"));
					QVERIFY(status(24).contains("no visible"));
				}
				box->setCurrentIndex(4);
				calls.objects.append(MockObject{CKO_PRIVATE_KEY, QByteArray(1, 4)});
				refresh->click();
				QVERIFY(status(4).contains("private"));
				QVERIFY(!box->itemIcon(4).isNull());
				calls.scenario = FindError;
				refresh->click();
				QVERIFY(status(4).contains("unknown"));
				QVERIFY(status(1).contains("unknown"));
				QVERIFY(!status(4).contains("private"));
				calls.objects.clear();
				calls.scenario = Empty;
				refresh->click();
				QVERIFY(status(4).contains("no visible"));
				QVERIFY(status(1).contains("no visible"));
				QVERIFY(box->itemIcon(4).isNull());
				QCOMPARE(box->currentData().toByteArray(), QByteArray(1, 4));
			}
			shown = true;
		});
		keyjob job("RSA:3072");
		job.slot = slotid(&module, 1);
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
			QVERIFY(!Database.model<db_key>()->newKey(job, "overview"));
		}
		QVERIFY(shown);
		QCOMPARE(calls.sessions, 0);
		QVERIFY(!calls.active);
		QCOMPARE(calls.readWrite, 0);
		QCOMPARE(calls.random, 0);
		QCOMPARE(passwords->expect_idx, 0);
		QCOMPARE(calls.login, 0);
		QCOMPARE(calls.generate, 0);
		QCOMPARE(calls.create, 0);
		QCOMPARE(calls.destroy, 0);
	}

	void refreshDestination_data()
	{
		QTest::addColumn<bool>("copy");
		QTest::newRow("generate") << false;
		QTest::newRow("copy") << true;
	}

	void refreshDestination()
	{
		QFETCH(bool, copy);
		MockPkcs11 module;
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		calls = {};
		calls.fixedIds = true;
		const QByteArray id(1, 5);
		calls.objects = {{CKO_PUBLIC_KEY, id}, {CKO_PRIVATE_KEY, id, 1, true, CKK_EC},
				{CKO_CERTIFICATE, id}, {CKO_CERTIFICATE, id, 1, false}};
		messages->errors.clear();
		passwords->setExpectations({});
		bool shown = false;
		QObject observer;
		QTimer::singleShot(0, &observer, [&]() {
			auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
			QVERIFY(dialog);
			// Close the modal dialog even if a check fails below.
			QTimer::singleShot(0, dialog, &QDialog::reject);
			auto *box = dialog->findChild<QComboBox *>("tokenBox");
			auto *key = dialog->findChild<QLabel *>("keyStatus");
			auto *cert = dialog->findChild<QLabel *>("certificateStatus");
			auto *refresh = dialog->findChild<QPushButton *>("refreshDestination");
			auto *buttons = dialog->findChild<QDialogButtonBox *>();
			auto *ok = buttons ? buttons->button(QDialogButtonBox::Ok) : nullptr;
			QVERIFY(box && key && cert && refresh && ok);
			QVERIFY(!refresh->isEnabled() && !ok->isEnabled());
			box->setCurrentIndex(box->findData(id));
			QVERIFY(refresh->isEnabled() && ok->isEnabled());
			const auto text = key->text().toLower();
			QVERIFY(text.contains("public") && text.contains("private"));
			QVERIFY(text.contains("rsa") && text.contains(QRegularExpression("\\bec\\b")));
			QVERIFY(cert->text().toLower().contains("stored"));
			QVERIFY(cert->text().toLower().contains("session"));

			calls.scenario = FindError;
			refresh->click();
			QVERIFY(key->text().toLower().contains("unknown"));
			QVERIFY(!key->text().toLower().contains("rsa"));
			QVERIFY(cert->text().toLower().contains("unknown"));
			QVERIFY(!cert->text().toLower().contains("stored"));
			calls.scenario = Empty;
			refresh->click();
			QCOMPARE(key->text().toLower(), text);
			box->setCurrentIndex(box->findData(QByteArray(1, 2)));
			QVERIFY(key->text().toLower().contains("no visible"));
			QVERIFY(cert->text().toLower().contains("no visible"));
			box->setCurrentIndex(box->findData(id));
			QCOMPARE(key->text().toLower(), text);
			box->setCurrentIndex(0);
			QVERIFY(key->text().isEmpty() && cert->text().isEmpty());
			QVERIFY(!refresh->isEnabled() && !ok->isEnabled());
			shown = true;
		});
		keyjob job("RSA:3072");
		job.slot = slotid(&module, 1);
		auto *keys = Database.model<db_key>();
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
			QVERIFY(!keys->newKey(job, "preview"));
		}
		QVERIFY(shown);
		QVERIFY(calls.readOnly > 0);
		QCOMPARE(calls.readWrite, 0);
		QCOMPARE(calls.sessions, 0);
		QCOMPARE(calls.random, 0);
		QCOMPARE(passwords->expect_idx, 0);
		QCOMPARE(calls.login, 0);
		QCOMPARE(calls.generate, 0);
		QCOMPARE(calls.create, 0);
		QCOMPARE(calls.destroy, 0);
		QVERIFY(keys->getAllKeys().isEmpty());
		QVERIFY(messages->errors.isEmpty());
	}

	void destinationPreview_data()
	{
		QTest::addColumn<Scenario>("scenario");
		QTest::addColumn<QString>("keyState");
		QTest::addColumn<QString>("certificateState");
		QTest::newRow("public-key") << Public << QString("visible") << QString("no-visible");
		QTest::newRow("private-key") << Private << QString("visible") << QString("no-visible");
		QTest::newRow("stored-certificate") << Certificate << QString("no-visible") << QString("stored");
		QTest::newRow("session-certificate") << SessionCertificate << QString("no-visible") << QString("session");
		QTest::newRow("no-visible-objects") << Empty << QString("no-visible") << QString("no-visible");
		QTest::newRow("private-hidden-until-login") << PrivateAfterLogin << QString("no-visible") << QString("no-visible");
		QTest::newRow("search-init-error") << InitError << QString("unknown") << QString("unknown");
		QTest::newRow("search-error") << FindError << QString("unknown") << QString("unknown");
		QTest::newRow("search-final-error") << FinalError << QString("unknown") << QString("unknown");
	}

	void destinationPreview()
	{
		QFETCH(Scenario, scenario);
		QFETCH(QString, keyState);
		QFETCH(QString, certificateState);
		MockPkcs11 module;
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		calls = {};
		calls.fixedIds = true;
		calls.scenario = scenario;
		const QByteArray id(1, 5);
		if (scenario == Public)
			calls.objects.append(MockObject{CKO_PUBLIC_KEY, id});
		if (scenario == Private)
			calls.objects.append(MockObject{CKO_PRIVATE_KEY, id});
		if (scenario == Certificate || scenario == SessionCertificate)
			calls.objects.append(MockObject{CKO_CERTIFICATE, id, 1,
							scenario == Certificate});
		messages->errors.clear();
		messages->notices.clear();
		passwords->setExpectations({});

		bool shown = false;
		QString keyText, certificateText, selectedRow;
		QObject observer;
		QTimer::singleShot(0, &observer, [&]() {
			auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
			auto *box = dialog ? dialog->findChild<QComboBox *>("tokenBox") : nullptr;
			if (!box) {
				if (dialog)
					dialog->reject();
				return;
			}
			const int index = box->findText("82:", Qt::MatchStartsWith);
			shown = index > 0 && box->itemData(index).toByteArray() == id;
			box->setCurrentIndex(index);
			selectedRow = box->currentText();
			QTimer::singleShot(0, dialog, [&, dialog]() {
				const auto *key = dialog->findChild<QLabel *>("keyStatus");
				const auto *certificate = dialog->findChild<QLabel *>("certificateStatus");
				keyText = key ? key->text() : QString();
				certificateText = certificate ? certificate->text() : QString();
				dialog->reject();
			});
		});
		keyjob job("RSA:3072");
		job.slot = slotid(&module, 1);
		QVERIFY(!Database.model<db_key>()->newKey(job, "preview"));
		QVERIFY(shown);
		QCOMPARE(calls.sessions, 0);
		QCOMPARE(passwords->expect_idx, 0);
		QCOMPARE(calls.login, 0);
		QCOMPARE(calls.generate, 0);
		QCOMPARE(calls.create, 0);
		QVERIFY(messages->errors.isEmpty());
		QVERIFY2(!keyText.isEmpty(), "The destination must show key visibility separately");
		QVERIFY2(!certificateText.isEmpty(), "The destination must show certificate visibility separately");
		QVERIFY2(calls.searches > 0, "The preview must inspect the selected token before login");

		auto matches = [](const QString &text, const QString &state) {
			const QString value = text.toLower();
			if (state == "visible")
				return value.contains("visible") && !value.contains("no visible") &&
					!value.contains("none visible") && !value.contains("not visible");
			if (state == "no-visible")
				return value.contains("no visible") || value.contains("none visible") ||
					value.contains("not visible");
			return value.contains(state);
		};
		QVERIFY2(matches(keyText, keyState), qPrintable(keyText));
		QVERIFY2(matches(certificateText, certificateState), qPrintable(certificateText));
		const QString summary = (selectedRow + " " + keyText + " " + certificateText).toLower();
		QVERIFY2(!summary.contains(QRegularExpression("\\b(free|empty|available)\\b")),
			"A preview must not promise that the destination is free or empty");
	}

	void failedSearchEndsFindOperation()
	{
		MockPkcs11 module;
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		calls = {};
		calls.scenario = FindError;
		pkcs11 p11;
		p11.startSession(slotid(&module, 1), false);
		pk11_attr_data id(CKA_ID, QByteArray(1, 5));
		pk11_attlist atts(id);
		atts << pk11_attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY);
		try {
			p11.objectList(atts);
			QFAIL("The mock search error was ignored");
		} catch (const errorEx &) { }
		QCOMPARE(calls.searches, 1);
		QVERIFY2(!calls.active, "C_FindObjectsFinal or session cleanup is required after a search error");
	}

	void observeDestination_data()
	{
		QTest::addColumn<Scenario>("scenario");
		QTest::newRow("other-id-and-slot") << Empty;
		QTest::newRow("keys-and-certificates") << MixedObjects;
		QTest::newRow("duplicate-keys") << DuplicateKeys;
		QTest::newRow("attribute-error") << AttributeError;
		QTest::newRow("malformed-attribute-length") << BadLength;
		QTest::newRow("read-only-open-error") << OpenError;
		QTest::newRow("wrong-token") << WrongToken;
		QTest::newRow("changed-during-search") << ChangedDuringSearch;
		QTest::newRow("init-error") << InitError;
		QTest::newRow("find-error") << FindError;
		QTest::newRow("final-error") << FinalError;
	}

	void observeDestination()
	{
		QFETCH(Scenario, scenario);
		MockPkcs11 module;
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		calls = {};
		const slotid slot(&module, 1);
		const auto expected = pkcs11().tokenInfo(slot);
		const auto id = QByteArray::fromHex("0005");
		calls.scenario = scenario;
		calls.objects = {{CKO_PUBLIC_KEY, QByteArray(1, 5)}, {CKO_PRIVATE_KEY, id, 2}};
		if (scenario != Empty) {
			calls.objects.append(MockObject{CKO_PUBLIC_KEY, id, 1, true, CKK_EC});
			calls.objects.append(MockObject{CKO_PRIVATE_KEY, id});
			calls.objects.append(MockObject{CKO_CERTIFICATE, id});
			calls.objects.append(MockObject{CKO_CERTIFICATE, id, 1, false});
		}
		if (scenario == DuplicateKeys)
			calls.objects.append(MockObject{CKO_PUBLIC_KEY, id});

		const auto info = pkcs11::observeDestination(slot, expected, id);
		QCOMPARE(calls.sessions, 0);
		QVERIFY(!calls.active);
		QCOMPARE(calls.readWrite, 0);
		QCOMPARE(calls.random, 0);
		QCOMPARE(calls.login, 0);
		QCOMPARE(calls.generate, 0);
		QCOMPARE(calls.create, 0);
		QCOMPARE(calls.destroy, 0);
		if (scenario != WrongToken)
			QCOMPARE(calls.readOnly, 1);
		if (scenario == WrongToken || scenario == OpenError)
			QCOMPARE(calls.searches, 0);

		if (scenario == Empty) {
			QCOMPARE(info.publicKeys.count, 0);
			QCOMPARE(info.privateKeys.count, 0);
			QCOMPARE(info.certificates, 0);
		} else if (scenario == MixedObjects || scenario == DuplicateKeys ||
			   scenario == AttributeError || scenario == BadLength) {
			const bool readable = scenario == MixedObjects || scenario == DuplicateKeys;
			QCOMPARE(info.publicKeys.count, scenario == DuplicateKeys ? 2 : 1);
			QCOMPARE(info.privateKeys.count, 1);
			QCOMPARE(info.publicKeys.type, scenario == MixedObjects ?
					CK_KEY_TYPE(CKK_EC) : CK_UNAVAILABLE_INFORMATION);
			QCOMPARE(info.privateKeys.type, readable ?
					CK_KEY_TYPE(CKK_RSA) : CK_UNAVAILABLE_INFORMATION);
			QCOMPARE(info.certificates, 2);
			QCOMPARE(info.storedCertificates, int(readable));
			QCOMPARE(info.sessionCertificates, int(readable));
		} else {
			QCOMPARE(info.publicKeys.count, -1);
			QCOMPARE(info.privateKeys.count, -1);
			QCOMPARE(info.certificates, -1);
			// A temporary failure must not poison the next observation.
			calls.scenario = Empty;
			const auto retry = pkcs11::observeDestination(slot, expected, id);
			QCOMPARE(retry.publicKeys.count, 1);
			QCOMPARE(retry.certificates, 2);
			QCOMPARE(calls.sessions, 0);
		}
	}

	void certificateKeyMismatch()
	{
		MockPkcs11 module;
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		calls = {};
		auto *keys = Database.model<db_key>();
		auto *card = dynamic_cast<CopyFixture *>(keys->insert(new CopyFixture));
		QVERIFY(card);
		auto cleanup = qScopeGuard([&] { keys->deletePKI(keys->index(card)); });
		QVERIFY(card->isToken());
		CopyFixture unrelated;
		pki_x509 cert("unrelated certificate");
		cert.setPubKey(&unrelated);
		cert.setRefKey(card);
		QCOMPARE(cert.getRefKey(), static_cast<pki_key *>(card));

		bool rejected = false;
		try {
			cert.store_token(false);
		} catch (const errorEx &err) {
			rejected = err.getString().contains("does not match the associated token key");
		}
		QVERIFY(rejected);
		QCOMPARE(calls.sessions, 0);
		QCOMPARE(calls.login, 0);
		QCOMPARE(calls.create, 0);

		cert.setPubKey(card);
		try {
			cert.store_token(false);
		} catch (const errorEx &err) {
			QFAIL(qPrintable(err.getString()));
		}
		QCOMPARE(calls.sessions, 0);

		pki_x509 missingKey("missing public key");
		missingKey.setRefKey(card);
		rejected = false;
		try {
			missingKey.store_token(false);
		} catch (const errorEx &err) {
			rejected = err.getString().contains("does not match the associated token key");
		}
		QVERIFY(rejected);
		QCOMPARE(calls.sessions, 0);
	}
};

QTEST_MAIN(test_token)
#include "test_token.moc"
