/* Exercise token cancellation without a smart card or a real provider. */
#include <QApplication>
#include <QInputDialog>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <openssl/evp.h>

#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/pki_scard.h"
#include "widgets/XcaWarning.h"
#include "PwDialogMock.h"

#include <memory>
#include <QPointer>
#include "lib/pki_x509.h"
#include "widgets/ImportMulti.h"
#include "ui_ImportMulti.h"

char segv_data[1024];

enum SlotChoice { AutomaticId, RejectSlot, Confirm9a, Confirm82 };
Q_DECLARE_METATYPE(SlotChoice)

static struct {
	int sessions, loginChecks, login, generate, create;
	bool fixedIds, authorized;
	QByteArray publicId, privateId;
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
	f->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *info) -> CK_RV {
		*info = {};
		if (!calls.fixedIds)
			return CKR_OK;
		qstrncpy((char *)info->manufacturerID, "Yubico (www.yubico.com)",
				sizeof(info->manufacturerID));
		qstrncpy((char *)info->model, "YubiKey YK5", sizeof(info->model));
		return CKR_OK;
	};
	f->C_OpenSession = [](CK_SLOT_ID, CK_FLAGS, void *, CK_NOTIFY,
				CK_SESSION_HANDLE *session) -> CK_RV {
		*session = 1;
		calls.sessions++;
		return CKR_OK;
	};
	f->C_CloseSession = [](CK_SESSION_HANDLE) -> CK_RV {
		calls.sessions--;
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
		info->state = calls.authorized ? CKS_RW_SO_FUNCTIONS : CKS_RW_PUBLIC_SESSION;
		return CKR_OK;
	};
	f->C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_ULONG) -> CK_RV {
		calls.login++;
		return CKR_FUNCTION_FAILED;
	};
	f->C_FindObjectsInit = [](CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG) -> CK_RV {
		return CKR_OK;
	};
	f->C_FindObjects = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR,
				CK_ULONG, CK_ULONG_PTR count) -> CK_RV {
		*count = 0;
		return CKR_OK;
	};
	f->C_FindObjectsFinal = [](CK_SESSION_HANDLE) -> CK_RV { return CKR_OK; };
	f->C_CreateObject = [](CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR,
				CK_ULONG, CK_OBJECT_HANDLE_PTR) -> CK_RV {
		calls.create++;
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

	void addDeletionItem(ImportMulti &dialog, bool certificate)
	{
		auto key = std::make_unique<CopyFixture>("1234");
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
		pkcs11_lib module(MOCK_PKCS11);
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
		pkcs11_lib module(MOCK_PKCS11);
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
		pkcs11_lib module(MOCK_PKCS11);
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
		QTest::newRow("confirm-82") << false << true << Confirm82;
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
		QTimer::singleShot(0, &observer, [&]() {
			auto *dlg = qobject_cast<QInputDialog *>(QApplication::activeModalWidget());
			if (!dlg)
				return;
			// Highlight a non-default slot before rejecting the dialog.
			const QString label = choice == Confirm9a ? "9a:" : "82:";
			const auto item = dlg->comboBoxItems().filter(label).value(0);
			dlg->setTextValue(item);
			shown = !item.isEmpty() && dlg->textValue() == item;
			if (choice == RejectSlot || !shown)
				dlg->reject();
			else
				dlg->accept();
		});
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
		QCOMPARE(calls.create, 0);
		QCOMPARE(done, 0);
		QVERIFY(keys->getAllKeys().isEmpty());
		QVERIFY(messages->notices.isEmpty());
		if (choice != RejectSlot && authorized) {
			QCOMPARE(calls.generate, 1);
			QCOMPARE(calls.publicId, QByteArray(1, choice == Confirm9a ? 1 : 5));
			QCOMPARE(calls.privateId, calls.publicId);
			QVERIFY(messages->errors.join(" ").contains("C_GenerateKeyPair"));
		} else {
			QCOMPARE(calls.generate, 0);
			QVERIFY(messages->errors.isEmpty());
		}
	}
};

QTEST_MAIN(test_token)
#include "test_token.moc"
