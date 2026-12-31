/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2009 - 2014 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

/* I will replace the ENGINE code by a PROVIDER in the future.
 * Suppress deprecation warnings for now in this file.
 */
#define OPENSSL_SUPPRESS_DEPRECATED 1

#include "pkcs11_lib.h"
#include "pkcs11.h"
#include "pk11_attribute.h"
#include "exception.h"
#include "db_base.h"
#include "func.h"
#include "pass_info.h"
#include "Passwd.h"
#include "entropy.h"

#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <QRegularExpression>
#include <QThread>

#include "PwDialogCore.h"
#include "XcaWarningCore.h"

#pragma message ("split PwDialog into console and GUI")
#include "ui_SelectToken.h"
#include <QPushButton>

namespace {
// YKCS11 pkcs11y.h defines these private-key attributes as CK_BYTE values.
constexpr CK_ATTRIBUTE_TYPE CKA_YUBICO_TOUCH_POLICY =
	CKA_VENDOR_DEFINED + 0x59554201UL;
constexpr CK_ATTRIBUTE_TYPE CKA_YUBICO_PIN_POLICY =
	CKA_VENDOR_DEFINED + 0x59554202UL;
}

void waitcursor(int start, int line)
{
	qDebug() << "Waitcursor" << (start ? "start" : "end") << line;
	ign_openssl_error();
	if (!IS_GUI_APP)
		return;
	if (start)
		QApplication::setOverrideCursor(QCursor(Qt::WaitCursor));
	else
		QApplication::restoreOverrideCursor();
}

pkcs11_lib_list pkcs11::libraries;
int pkcs11::pctr;

pkcs11::pkcs11()
{
	session = CK_INVALID_HANDLE;
	p11obj = CK_INVALID_HANDLE;
	qDebug() << "PKCS11 Counter"<< ++pctr;
}

pkcs11::~pkcs11()
{
	try { closeSession(p11slot); } catch ( ... ) { }
	qDebug() << "PKCS11 Counter"<< --pctr;
}

void pkcs11::closeSession(const slotid &slot)
{
	if (session != CK_INVALID_HANDLE && slot.p11()) {
		CK_RV rv;
		CALL_P11_C(p11slot.lib, C_CloseSession, session);
		if (rv != CKR_OK)
			pk11error(slot, "C_CloseSession", rv);
	}
	session = CK_INVALID_HANDLE;
}

void pkcs11::startSession(const slotid &slot, bool rw)
{
	CK_RV rv;
	CK_SESSION_HANDLE handle = CK_INVALID_HANDLE;
	unsigned long flags = CKF_SERIAL_SESSION | (rw ? CKF_RW_SESSION : 0);

	closeSession(slot);

	CALL_P11_C(slot.lib, C_OpenSession,
			slot.id, flags, NULL, NULL, &handle);
	if (rv != CKR_OK)
		pk11error(slot, "C_OpenSession", rv);
	p11slot = slot;
	session = handle;
}

static const char yubicoManufacturer[] = "Yubico (www.yubico.com)";

bool pkcs11::isYubiHsm(const QString &manufacturer, const QString &model)
{
	return manufacturer.trimmed() == yubicoManufacturer && model.trimmed() == "YubiHSM";
}

static bool isYubiHsmModule(pkcs11_lib *lib)
{
	if (!lib || !lib->isLoaded() || !lib->ptr()->C_GetInfo)
		return false;

	CK_INFO info{};
	CK_RV rv;
	CALL_P11_C(lib, C_GetInfo, &info);
	return rv == CKR_OK &&
		UTF8QSTRING(info.manufacturerID, sizeof(info.manufacturerID)) == yubicoManufacturer &&
		UTF8QSTRING(info.libraryDescription, sizeof(info.libraryDescription)) ==
			"YubiHSM PKCS#11 Library";
}

bool pkcs11::isYubiHsmToken(const slotid &slot, const tkInfo &info)
{
	return isYubiHsm(info.manufacturerID(), info.model()) &&
		isYubiHsmModule(slot.lib);
}

bool pkcs11::isYubiHsmToken() const
{
	return isYubiHsmToken(p11slot, tokenInfo());
}

// A YubiHSM can hide even public objects until the user logs in. Route the
// prompt by module, model and serial before looking for the stored key.
void pkcs11::startYubiHsmSession(const QString &serial)
{
	if (serial.isEmpty())
		throw errorEx(QObject::tr("The stored YubiHSM serial number is missing."));
	// An all-zero serial can mean that device information was unavailable.
	if (serial.count(QChar('0')) == serial.size())
		throw errorEx(QObject::tr("The stored YubiHSM serial number is unavailable."));

	auto matches = [&serial](const tkInfo &info) {
		return isYubiHsm(info.manufacturerID(), info.model()) && info.serial() == serial;
	};
	slotid selected(nullptr, 0);
	for (int i = 0; i < libraries.rowCount(); ++i) {
		auto *lib = libraries.libByModelIndex(libraries.index(i, 0));
		if (!isYubiHsmModule(lib))
			continue;
		for (CK_SLOT_ID id : lib->getSlotList()) {
			const slotid candidate(lib, id);
			tkInfo info;
			CK_RV rv = tokenInfo(candidate, &info);
			if (rv == CKR_TOKEN_NOT_PRESENT)
				continue;
			if (rv != CKR_OK)
				pk11error(candidate, "C_GetTokenInfo", rv);
			if (!matches(info))
				continue;
			if (selected.lib)
				throw errorEx(QObject::tr("More than one slot matches YubiHSM #%1.").arg(serial));
			selected = candidate;
		}
	}
	if (!selected.lib)
		throw errorEx(QObject::tr("YubiHSM #%1 was not found.").arg(serial));

	startSession(selected, false);
	auto checkSession = [&]() {
		CK_SESSION_INFO info{};
		CK_RV rv;
		CALL_P11_C(p11slot.lib, C_GetSessionInfo, session, &info);
		if (rv != CKR_OK)
			pk11error("C_GetSessionInfo", rv);
		const auto token = tokenInfo();
		if (info.slotID != selected.id || !isYubiHsmModule(selected.lib) ||
			!matches(token))
			throw errorEx(QObject::tr("The selected YubiHSM has changed."));
		if (info.state == CKS_RO_PUBLIC_SESSION && token.protAuthPath())
			throw errorEx(QObject::tr("This YubiHSM requires a protected authentication path."));
		return info.state;
	};

	// Login is shared by sessions on a slot. Never log out another caller.
	const CK_STATE state = checkSession();
	if (state == CKS_RO_USER_FUNCTIONS)
		return;
	if (state != CKS_RO_PUBLIC_SESSION)
		throw errorEx(QObject::tr("Unexpected YubiHSM session state."));

	Passwd pin;
	pass_info prompt(XCA_TITLE, QObject::tr(
		"Enter the credentials for YubiHSM #%1.\n"
		"For password login, type the four hexadecimal digits of the authentication key ID "
		"immediately followed by the password.\n"
		"Leave hexadecimal conversion unchecked.").arg(serial));
	prompt.setPin();
	if (PwDialogCore::execute(&prompt, &pin) != pw_ok)
		throw errorEx(QObject::tr("YubiHSM login cancelled."));

	// The user may have changed devices while the dialog was open.
	if (checkSession() != CKS_RO_PUBLIC_SESSION)
		throw errorEx(QObject::tr("The YubiHSM session changed during login."));
	CK_RV rv;
	CALL_P11_C(p11slot.lib, C_Login, session, CKU_USER, pin.constUchar(), pin.size());
	if (rv != CKR_OK)
		pk11error("C_Login", rv);
	if (checkSession() != CKS_RO_USER_FUNCTIONS)
		throw errorEx(QObject::tr("The YubiHSM session is not authenticated."));
}

void pkcs11::getRandom()
{
	CK_BYTE buf[64];
	CK_ULONG len = sizeof buf;
	CK_RV rv;

	if (Entropy::get(buf, len)) {
		CALL_P11_C(p11slot.lib, C_SeedRandom, session, buf, len);
	}
	CALL_P11_C(p11slot.lib, C_GenerateRandom, session, buf, len);
	if (rv == CKR_OK)
		Entropy::add_buf(buf, len);
	else
		qDebug("C_GenerateRandom: %s", pk11errorString(rv));
}

QList<CK_MECHANISM_TYPE> pkcs11::mechanismList(const slotid &slot)
{
	CK_RV rv;
	CK_MECHANISM_TYPE *m;
	QList<CK_MECHANISM_TYPE> ml;
	unsigned long count;

	CALL_P11_C(slot.lib, C_GetMechanismList, slot.id, NULL, &count);
	if (count != 0) {
		m = (CK_MECHANISM_TYPE *)malloc(count *sizeof(*m));
		Q_CHECK_PTR(m);

		CALL_P11_C(slot.lib, C_GetMechanismList, slot.id, m, &count);
		if (rv != CKR_OK) {
			free(m);
			pk11error(slot, "C_GetMechanismList", rv);
		}
		for (unsigned i=0; i<count; i++) {
			ml << m[i];
		}
		free(m);
	}
	return ml;
}

void pkcs11::mechanismInfo(const slotid &slot, CK_MECHANISM_TYPE m,
						CK_MECHANISM_INFO *info)
{
	CK_RV rv;
	CALL_P11_C(slot.lib, C_GetMechanismInfo, slot.id, m, info);
	if (rv != CKR_OK) {
		pk11error(slot, "C_GetMechanismInfo", rv);
	}
}

void pkcs11::logout()
{
	CK_RV rv;
	p11slot.isValid();
	CALL_P11_C(p11slot.lib, C_Logout, session);
	if (rv != CKR_OK && rv != CKR_USER_NOT_LOGGED_IN)
		pk11error("C_Logout", rv);
}

bool pkcs11::needsLogin(bool so)
{
	CK_SESSION_INFO sinfo;
	CK_RV rv;

	p11slot.isValid();
	CALL_P11_C(p11slot.lib, C_GetSessionInfo, session, &sinfo);
	if (rv != CKR_OK)
		pk11error("C_GetSessionInfo", rv);

	switch (sinfo.state) {
	case CKS_RO_PUBLIC_SESSION:
	case CKS_RW_PUBLIC_SESSION:
		return true;
	case CKS_RW_SO_FUNCTIONS:
		if (so) {
			return false;
		} else {
			logout();
			return true;
		}
	case CKS_RO_USER_FUNCTIONS:
	case CKS_RW_USER_FUNCTIONS:
		if (!so) {
			return false;
		} else {
			logout();
			return true;
		}
	}
	return true;
}

void pkcs11::login(unsigned char *pin, unsigned long pinlen,
		CK_USER_TYPE user, bool allowAlreadyLoggedIn)
{
	CK_RV rv;
	const bool worker = QThread::currentThread() != qApp->thread();

	p11slot.isValid();
	if (!worker) {
		CALL_P11_C(p11slot.lib, C_Login, session, user, pin, pinlen);
	} else {
		// The protected authentication path runs in a worker thread.
		// CALL_P11_C would access QApplication's cursor from that thread.
		rv = p11slot.p11()->C_Login(session, user, pin, pinlen);
		ign_openssl_error();
	}
	if (rv != CKR_OK &&
		!(allowAlreadyLoggedIn && rv == CKR_USER_ALREADY_LOGGED_IN)) {
		if (worker)
			throw errorEx(QObject::tr("PKCS#11 function 'C_Login' failed: %1")
				.arg(pk11errorString(rv)));
		pk11error("C_Login", rv);
	}
}

class pinPadLoginThread: public QThread
{
	CK_USER_TYPE user;
	bool allowAlreadyLoggedIn;
	pkcs11 *p11;
    public:
	errorEx err;
	pinPadLoginThread(pkcs11 *_p11, CK_USER_TYPE _user,
			bool _allowAlreadyLoggedIn) : QThread()
	{
		user = _user;
		allowAlreadyLoggedIn = _allowAlreadyLoggedIn;
		p11 = _p11;
	}
	void run()
	{
		try {
			p11->login(NULL, 0, user, allowAlreadyLoggedIn);
		} catch (errorEx &e) {
			err = e;
		}
	}
};

static QDialog *newPinPadBox()
{
	QDialog *box = new QDialog(NULL, Qt::WindowStaysOnTopHint);
	box->setWindowTitle(XCA_TITLE);
	QHBoxLayout *h = new QHBoxLayout(box);
	QLabel *l = new QLabel();
	l->setPixmap(QPixmap(":scardImg"));
	l->setMaximumSize(QSize(95, 40));
	l->setScaledContents(true);
	h->addWidget(l);
	l = new QLabel(QObject::tr("Please enter the PIN on the PinPad"));
	h->addWidget(l);
	return box;
}

bool pkcs11::tokenLoginForModification()
{
	tkInfo ti = tokenInfo();
	// YKCS11 requires SO access, while the YubiHSM module only accepts USER.
	const bool hsm = isYubiHsmToken(p11slot, ti);
	const bool so = !hsm && ti.need_SO_for_object_mod();
	QString prompt;
	if (so && isYkcs11Piv(p11slot)) {
		prompt = QObject::tr("Please enter the PIV Management Key for token %1 as hexadecimal text.\n"
			"If it is PIN-protected, enter the PIV PIN instead.\n"
			"Do not enter the PUK. Leave the hexadecimal conversion checkbox unchecked.");
	}
	return !tokenLoginWithPrompt(ti.label(), so, false, prompt).isNull();
}

QString pkcs11::tokenLogin(const QString &name, bool so, bool force)
{
	return tokenLoginWithPrompt(name, so, force, QString());
}

QString pkcs11::tokenLoginWithPrompt(const QString &name, bool so,
		bool force, const QString &prompt)
{
	Passwd pin;
	bool need_login;

	QString text = prompt.isEmpty() ? (so ?
		QObject::tr("Please enter the SO PIN (PUK) of the token %1"):
		QObject::tr("Please enter the PIN of the token %1")) : prompt;

	pass_info p(XCA_TITLE, text.arg(name));
	p.setPin();
	need_login = needsLogin(so);
	if (force || need_login) {
		if (!need_login)
			logout();
		if (tokenInfo().protAuthPath()) {
			pin = ""; // Indicate success
			QDialog *pinpadbox = newPinPadBox();
			pinpadbox->show();
			pinPadLoginThread ppt(this, so ? CKU_SO : CKU_USER, true);
			ppt.start();
			while(!ppt.wait(20)) {
				qApp->processEvents();
				pinpadbox->raise();
			}
			delete pinpadbox;
			if (!ppt.err.isEmpty())
				throw errorEx(ppt.err);
		} else {
			if (PwDialogCore::execute(&p, &pin, false) != 1)
				return QString();
			login(pin.constUchar(), pin.size(),
				so ? CKU_SO : CKU_USER, true);
		}
	} else {
		return QString("");
	}
	return QString(pin);
}

QString tkInfo::displayName() const
{
	const QString tokenLabel = label().simplified();
	QString name = tokenLabel;
	const QString type = model().simplified();
	const QString number = serial().simplified();
	if (name.isEmpty())
		name = type;
	else if (!type.isEmpty() && type != name)
		name += " (" + type + ")";
	if (name.isEmpty())
		name = manufacturerID().simplified();

	// Some providers already include the serial number in the label.
	if (!number.isEmpty()) {
		const QRegularExpression serialWord("(?<![a-zA-Z0-9])" +
				QRegularExpression::escape(number) + "(?![a-zA-Z0-9])");
		if (!tokenLabel.contains(serialWord))
			name += " #" + number;
	}
	return name.isEmpty() ? QObject::tr("Unnamed token") : name.trimmed();
}

bool pkcs11::contextLogin(const tkInfo &info, ContextOperation operation)
{
	if (info.protAuthPath()) {
		if (!IS_GUI_APP) {
			login(NULL, 0, CKU_CONTEXT_SPECIFIC);
			return true;
		}
		QDialog *pinpadbox = newPinPadBox();
		pinpadbox->setWindowModality(Qt::ApplicationModal);
		pinpadbox->setWindowFlag(Qt::WindowCloseButtonHint, false);
		pinpadbox->show();
		pinPadLoginThread ppt(this, CKU_CONTEXT_SPECIFIC, false);
		ppt.start();
		while (!ppt.wait(20)) {
			qApp->processEvents();
			pinpadbox->raise();
		}
		delete pinpadbox;
		if (!ppt.err.isEmpty())
			throw errorEx(ppt.err);
		return true;
	}

	Passwd pin;
	const QString text = operation == ContextOperation::Signature ?
		QObject::tr("Please enter the PIN of the token %1 for this signature") :
		QObject::tr("Please enter the PIN of the token %1 for this decryption");
	pass_info prompt(XCA_TITLE, text.arg(info.label()));
	prompt.setPin();
	if (PwDialogCore::execute(&prompt, &pin, false) != pw_ok)
		return false;
	login(pin.constUchar(), pin.size(), CKU_CONTEXT_SPECIFIC);
	return true;
}

bool pkcs11::selectToken(slotid *slot, QWidget *w)
{
	slotidList p11_slots = getSlotList();

	QStringList slotnames;
	QList<int> slotsWithToken;

	for (int i = 0; i < p11_slots.count(); i++) {
		try {
			tkInfo info;
			CK_RV rv = tokenInfo(p11_slots[i], &info);
			if (rv == CKR_TOKEN_NOT_PRESENT)
				continue;
			slotsWithToken.append(i);
			slotnames << info.displayName();
		} catch (errorEx &e) {
			XCA_WARN(QString("Error: %1").arg(e.getString()));
		}
	}
	switch (slotnames.count()) {
	case 0:
		XCA_WARN(QObject::tr("No Security token found"));
		return false;
	case 1:
		*slot = p11_slots[slotsWithToken[0]];
		return true;
	}
	Ui::SelectToken ui;
	QDialog *select_slot = new QDialog(w);
	ui.setupUi(select_slot);
	ui.image->setPixmap(QPixmap(":scardImg"));
	ui.tokenBox->addItems(slotnames);
	ui.buttonBox->button(QDialogButtonBox::Ok)->setText(QObject::tr("Select"));
	select_slot->setWindowTitle(XCA_TITLE);
	if (select_slot->exec() == 0) {
		delete select_slot;
		return false;
	}
	int selected = ui.tokenBox->currentIndex();
	*slot = p11_slots[slotsWithToken[selected]];
	delete select_slot;
	return true;
}

void pkcs11::setPin(unsigned char *oldPin, unsigned long oldPinLen,
	    unsigned char *pin, unsigned long pinLen)
{
	CK_RV rv;
	p11slot.isValid();
	CALL_P11_C(p11slot.lib, C_SetPIN, session,
			oldPin, oldPinLen, pin, pinLen);
	if (rv != CKR_OK)
		pk11error("C_SetPIN", rv);
}

static QString newSoPinTxt = QObject::tr(
		"Please enter the new SO PIN (PUK) for the token: '%1'");
static QString newPinTxt = QObject::tr(
		"Please enter the new PIN for the token: '%1'");

void pkcs11::changePin(const slotid &slot, bool so)
{
	Passwd newPin, pinp;
	QString pin;

	startSession(slot, true);
	tkInfo ti = tokenInfo();

	if (ti.protAuthPath()) {
		setPin(NULL, 0, NULL, 0);
		return;
	}

	pin = tokenLogin(ti.label(), so, true);
	if (pin.isNull())
		return;

	QString msg = so ? newSoPinTxt : newPinTxt;
	pass_info p(XCA_TITLE, msg.arg(ti.label()) + "\n" + ti.pinInfo());
	p.setPin();

	if (PwDialogCore::execute(&p, &newPin, true) == 1) {
		pinp = pin.toLatin1();
		setPin(pinp.constUchar(), pinp.size(),
			newPin.constUchar(), newPin.size());
	}
	logout();
}

void pkcs11::initPin(const slotid &slot)
{
	Passwd newPin, pinp;
	int ret = 1;

	startSession(slot, true);
	tkInfo ti = tokenInfo();

	if (tokenLogin(ti.label(), true, false).isNull())
		return;

	pass_info p(XCA_TITLE, newPinTxt.arg(ti.label()) + "\n" + ti.pinInfo());
	p.setPin();

	if (!ti.protAuthPath()) {
		ret = PwDialogCore::execute(&p, &newPin, true);
		pinp = newPin;
	}
	p11slot.isValid();
	if (ret == 1) {
		CK_RV rv;
		CALL_P11_C(p11slot.lib, C_InitPIN, session,
				pinp.constUchar(), pinp.size());
		if (rv != CKR_OK)
			pk11error("C_InitPIN", rv);
	}
	logout();
}

void pkcs11::initToken(const slotid &slot, unsigned char *pin, int pinlen,
		QString label)
{
	CK_RV rv;
	unsigned char clabel[32];
	QByteArray ba = label.toUtf8().left(32);
	memset(clabel, ' ', 32);
	memcpy(clabel, ba.constData(), ba.size());

	CALL_P11_C(slot.lib, C_InitToken, slot.id, pin, pinlen, clabel);
	if (rv != CKR_OK)
		pk11error(slot, "C_InitToken", rv);
}

tkInfo pkcs11::tokenInfo(const slotid &slot) const
{
	tkInfo ti;
	CK_RV rv = tokenInfo(slot, &ti);

	if (rv != CKR_OK) {
		pk11error(slot, "C_GetTokenInfo", rv);
	}
	return ti;
}

CK_RV pkcs11::tokenInfo(const slotid &slot, tkInfo *tkinfo) const
{
	CK_TOKEN_INFO token_info;
	CK_RV rv;

	CALL_P11_C(slot.lib, C_GetTokenInfo, slot.id, &token_info);
	if (rv == CKR_OK)
		tkinfo->set(&token_info);
	return rv;
}

void pkcs11::loadAttribute(pk11_attribute &attribute, CK_OBJECT_HANDLE object)
{
	p11slot.isValid();
	attribute.load(p11slot, session, object);
}

void pkcs11::storeAttribute(pk11_attribute &attribute, CK_OBJECT_HANDLE object)
{
	p11slot.isValid();
	attribute.store(p11slot, session, object);
}

CK_OBJECT_HANDLE pkcs11::createObject(pk11_attlist &attrs)
{
	CK_RV rv;
	CK_OBJECT_HANDLE obj;

	p11slot.isValid();
	CALL_P11_C(p11slot.lib, C_CreateObject, session,
			attrs.getAttributes(), attrs.length(), &obj);
	if (rv != CKR_OK) {
		pk11error("C_CreateObject", rv);
	}
	return obj;
}

int pkcs11::deleteObjects(QList<CK_OBJECT_HANDLE> objects)
{
	CK_RV rv;

	p11slot.isValid();
	for (int i=0; i< objects.count(); i++) {
		CALL_P11_C(p11slot.lib, C_DestroyObject, session, objects[i]);
		if (rv != CKR_OK) {
			pk11error("C_DestroyObject", rv);
		}
	}
	return objects.count();
}

#define ID_LEN 8
pk11_attr_data pkcs11::findUniqueID(unsigned long oclass) const
{
	pk11_attr_data id(CKA_ID);
	pk11_attr_ulong class_att(CKA_CLASS, oclass);

	while (1) {
		unsigned char buf[ID_LEN];
		pk11_attlist atts(class_att);
		RAND_bytes(buf, ID_LEN);
		id.setValue(buf, ID_LEN);
		atts << id;
		if (objectList(atts).count() == 0)
			break;
	}
	return id;
}

pkcs11::DestinationInfo pkcs11::observeDestination(const slotid &slot,
				const tkInfo &expected, const QByteArray &id)
{
	if (id.isEmpty() || !slot.lib || !slot.p11())
		return {};

	pkcs11 preview;
	DestinationInfo result;
	auto objects = [&](CK_OBJECT_CLASS type) {
		pk11_attlist atts(pk11_attr_data(CKA_ID, id));
		atts << pk11_attr_ulong(CKA_CLASS, type);
		return preview.objectList(atts);
	};
	auto read = [&](CK_OBJECT_HANDLE object, CK_ATTRIBUTE_TYPE type, auto &value) {
		if (!slot.p11()->C_GetAttributeValue)
			return false;
		CK_ATTRIBUTE attr{type, &value, sizeof(value)};
		CK_RV rv;
		CALL_P11_C(slot.lib, C_GetAttributeValue, preview.session, object, &attr, 1);
		return rv == CKR_OK && attr.ulValueLen == sizeof(value);
	};
	auto keys = [&](CK_OBJECT_CLASS type, DestinationInfo::Keys &info) {
		const auto matches = objects(type);
		info.count = matches.size();
		CK_KEY_TYPE keyType = CK_UNAVAILABLE_INFORMATION;
		if (info.count == 1 && read(matches.first(), CKA_KEY_TYPE, keyType))
			info.type = keyType;
	};
	try {
		preview.startSession(slot, false);
		if (!expected.sameToken(preview.tokenInfo()))
			return {};
		keys(CKO_PUBLIC_KEY, result.publicKeys);
		keys(CKO_PRIVATE_KEY, result.privateKeys);
		const auto certs = objects(CKO_CERTIFICATE);
		result.certificates = certs.size();
		for (auto cert : certs) {
			CK_BBOOL stored = 0xff;
			if (!read(cert, CKA_TOKEN, stored))
				continue;
			if (stored == CK_TRUE)
				++result.storedCertificates;
			else if (stored == CK_FALSE)
				++result.sessionCertificates;
		}
		if (!expected.sameToken(preview.tokenInfo()))
			return {};
	} catch (const errorEx &) {
		// Incomplete searches cannot establish absence. Discard this session.
		return {};
	}
	return result;
}

void pkcs11::checkFixedKeyId(const pk11_attr_data &id, const QString &destination) const
{
	// Match the exact ID in this session. A key may have no certificate.
	for (auto type : {CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKO_CERTIFICATE}) {
		pk11_attlist atts(id);
		atts << pk11_attr_ulong(CKA_CLASS, type);
		if (objectList(atts).isEmpty())
			continue;

		const QString where = destination.isEmpty() ?
			QString("CKA_ID %1").arg(QString::fromLatin1(id.getData().toHex().toUpper())) :
			destination;
		if (type != CKO_CERTIFICATE)
			throw errorEx(QObject::tr(
				"The token already contains a key at %1. Choose another slot.").arg(where));

		// A session certificate may also indicate an existing key.
		atts << pk11_attr_bool(CKA_TOKEN, true);
		if (objectList(atts).isEmpty())
			throw errorEx(QObject::tr(
				"A session certificate is visible at %1. Choose another slot.").arg(where));
		throw errorEx(QObject::tr(
			"The token already contains a certificate at %1. Choose another slot.").arg(where));
	}
}

bool pkcs11::isYkcs11Piv(const slotid &slot)
{
	if (!slot.lib || !slot.p11() || !slot.p11()->C_GetInfo)
		return false;
	CK_INFO info{};
	// This can also run in the key generation worker: no QApplication access.
	CK_RV rv = slot.p11()->C_GetInfo(&info);
	ign_openssl_error();
	if (rv != CKR_OK)
		return false;
	return UTF8QSTRING(info.manufacturerID, sizeof(info.manufacturerID)) ==
			"Yubico (www.yubico.com)" &&
		UTF8QSTRING(info.libraryDescription,
			sizeof(info.libraryDescription)) ==
			"PKCS#11 PIV Library (SP-800-73)";
}

void pkcs11::checkGenerationPolicy(const slotid &slot, const tkInfo &info,
		const Ykcs11GenerationPolicy &policy)
{
	if (!policy.valid())
		throw errorEx(QObject::tr("Invalid token key policy"));
	if (!policy.explicitPolicy())
		return;
	if (!isYkcs11Piv(slot))
		throw errorEx(QObject::tr("The selected PKCS#11 module does not support the requested key policy"));
	if (!policy.supportedByFirmware(info.firmwareVersion()))
		throw errorEx(QObject::tr("The token firmware does not support the requested key policy"));
}

pk11_attr_data pkcs11::findUniqueHsmId()
{
	if (!isYubiHsmToken() || needsLogin(false))
		throw errorEx(QObject::tr("YubiHSM key ID selection requires an authenticated session."));

	// The native YubiHSM object ID is two bytes in network byte order. A
	// longer CKA_ID can need a separate metadata object and capability.
	for (int attempt = 0; attempt < 64; ++attempt) {
		unsigned char value[2];
		if (RAND_bytes(value, sizeof(value)) != 1)
			throw errorEx(QObject::tr("Could not generate a YubiHSM key ID."));
		// Leave the low 0x00xx range available for established objects.
		if (value[0] == 0)
			continue;
		pk11_attr_data id(CKA_ID, value, sizeof(value));
		bool occupied = false;
		for (CK_OBJECT_CLASS cls : {CKO_PUBLIC_KEY, CKO_PRIVATE_KEY}) {
			pk11_attlist attrs(pk11_attr_ulong(CKA_CLASS, cls));
			attrs << id;
			if (!objectList(attrs).isEmpty()) {
				occupied = true;
				break;
			}
		}
		if (!occupied)
			return id;
	}
	throw errorEx(QObject::tr("Could not find an unused YubiHSM key ID."));
}

pk11_attr_data pkcs11::generateKey(QString name, unsigned long mech,
				unsigned long bits, int nid, const pk11_attr_data &id,
				const Ykcs11GenerationPolicy &policy,
				CK_OBJECT_HANDLE *publicObject,
				CK_OBJECT_HANDLE *privateObject)
{
#ifdef OPENSSL_NO_EC
	(void)nid;
#endif
	tkInfo ti = tokenInfo();
	checkGenerationPolicy(p11slot, ti, policy);
	const bool hsm = isYubiHsmToken();
	if (hsm && mech != CKM_RSA_PKCS_KEY_PAIR_GEN)
		throw errorEx(QObject::tr("Only RSA signing key generation is supported on YubiHSM."));
	if (hsm && (id.getData().size() != 2 || name.toUtf8().size() > 40))
		throw errorEx(QObject::tr("YubiHSM generation requires a two-byte ID and a label of at most 40 UTF-8 bytes."));
	CK_RV rv;
	CK_OBJECT_HANDLE pubkey = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE privkey = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE dsa_param_obj;
	pk11_attlist priv_atts, pub_atts, dsa_param;
	CK_MECHANISM mechanism = {mech, NULL_PTR, 0};
	pk11_attr_data label(CKA_LABEL, name.toUtf8());

	pub_atts << label << id <<
		pk11_attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY) <<
		pk11_attr_bool(CKA_TOKEN, true);

	priv_atts << label << id <<
		pk11_attr_ulong(CKA_CLASS, CKO_PRIVATE_KEY) <<
		pk11_attr_bool(CKA_TOKEN, true) <<
		pk11_attr_bool(CKA_PRIVATE, true) <<
		pk11_attr_bool(CKA_SENSITIVE, true);
	if (hsm) {
		pub_atts << pk11_attr_bool(CKA_VERIFY, true);
		priv_atts << pk11_attr_bool(CKA_SIGN, true) <<
			pk11_attr_bool(CKA_EXTRACTABLE, false);
	} else {
		pub_atts << pk11_attr_bool(CKA_PRIVATE, false) <<
			pk11_attr_bool(CKA_ENCRYPT, true) <<
			pk11_attr_bool(CKA_VERIFY, true) <<
			pk11_attr_bool(CKA_WRAP, true);
		priv_atts << pk11_attr_bool(CKA_DECRYPT, true) <<
			pk11_attr_bool(CKA_SIGN, true) <<
			pk11_attr_bool(CKA_UNWRAP, true);
		if (policy.pin != Ykcs11GenerationPolicy::Pin::DeviceDefault) {
			const CK_BYTE value = static_cast<CK_BYTE>(policy.pin);
			priv_atts << pk11_attr_data(CKA_YUBICO_PIN_POLICY, &value,
							 sizeof(value));
		}
		if (policy.touch != Ykcs11GenerationPolicy::Touch::DeviceDefault) {
			const CK_BYTE value = static_cast<CK_BYTE>(policy.touch);
			priv_atts << pk11_attr_data(CKA_YUBICO_TOUCH_POLICY, &value,
							 sizeof(value));
		}
	}

	switch (mech) {
	case CKM_RSA_PKCS_KEY_PAIR_GEN:
		pub_atts <<
		pk11_attr_ulong(CKA_MODULUS_BITS, bits) <<
		pk11_attr_data(CKA_PUBLIC_EXPONENT, 0x10001);
		break;
	case CKM_DSA_KEY_PAIR_GEN: {
		//DSA: Spec Page 191 (175) C_GenerateKey
		CK_MECHANISM mechanism = {CKM_DSA_PARAMETER_GEN, NULL_PTR, 0};

		dsa_param << label <<
			pk11_attr_ulong(CKA_CLASS, CKO_DOMAIN_PARAMETERS) <<
			pk11_attr_ulong(CKA_KEY_TYPE, CKK_DSA) <<
			pk11_attr_bool(CKA_TOKEN, !ti.set_token_attr_false_dsa_param()) <<
			pk11_attr_bool(CKA_PRIVATE, false) <<
			pk11_attr_ulong(CKA_PRIME_BITS, bits);
		p11slot.isValid();
		CALL_P11_C(p11slot.lib, C_GenerateKey, session, &mechanism,
			dsa_param.getAttributes(), dsa_param.length(),
			&dsa_param_obj);
		if (rv != CKR_OK)
			pk11error("C_GenerateKey(DSA_PARAMETER)", rv);

		pk11_attr_data p(CKA_PRIME), q(CKA_SUBPRIME), g(CKA_BASE);
		loadAttribute(p, dsa_param_obj);
		loadAttribute(q, dsa_param_obj);
		loadAttribute(g, dsa_param_obj);

		pub_atts << p << q << g;
		break;
	}
#ifndef OPENSSL_NO_EC
	case CKM_EC_KEY_PAIR_GEN: {
		CK_MECHANISM_INFO info;
		mechanismInfo(p11slot, CKM_EC_KEY_PAIR_GEN, &info);

		EC_GROUP *group = EC_GROUP_new_by_curve_name(nid);

		EC_GROUP_set_asn1_flag(group,
			((info.flags & CKF_EC_NAMEDCURVE) || ti.force_keygen_named_curve()) ?
				OPENSSL_EC_NAMED_CURVE : 0);

		priv_atts << pk11_attr_bool(CKA_DERIVE, false);
		pub_atts << pk11_attr_data(CKA_EC_PARAMS,
			i2d_bytearray(I2D_VOID(i2d_ECPKParameters), group));
		EC_GROUP_free(group);
		break;
	}
#endif
	default:
		throw errorEx(("Unsupported Key generation mechanism"));
	}
	p11slot.isValid();
	CALL_P11_C(p11slot.lib, C_GenerateKeyPair, session, &mechanism,
		pub_atts.getAttributes(), pub_atts.length(),
		priv_atts.getAttributes(), priv_atts.length(),
		&pubkey, &privkey);
	if (rv != CKR_OK) {
		if (hsm)
			throw errorEx(QObject::tr("C_GenerateKeyPair failed on YubiHSM: %1. The key may already exist; inspect the token before retrying.")
				.arg(pk11errorString(rv)));
		pk11error("C_GenerateKeyPair", rv);
	}
	if (publicObject)
		*publicObject = pubkey;
	if (privateObject)
		*privateObject = privkey;
	return id;
}

QList<CK_OBJECT_HANDLE> pkcs11::objectList(pk11_attlist &atts) const
{
	CK_RV rv;
	CK_OBJECT_HANDLE objects[256];
	QList<CK_OBJECT_HANDLE> list;
	unsigned long len, i, att_num;
	CK_ATTRIBUTE *attribute;

	att_num = atts.get(&attribute);

	p11slot.isValid();
	CALL_P11_C(p11slot.lib, C_FindObjectsInit, session, attribute, att_num);

	if (rv != CKR_OK)
		pk11error("C_FindObjectsInit", rv);

	do {
		CALL_P11_C(p11slot.lib, C_FindObjects, session,
				objects, 256, &len);
		if (rv != CKR_OK)
			break;
		for (i=0; i<len; i++)
			list += objects[i];
	} while (len);

	// Always end an initialized search, preserving the original failure.
	const CK_RV findResult = rv;
	CALL_P11_C(p11slot.lib, C_FindObjectsFinal, session);
	if (findResult != CKR_OK)
		pk11error("C_FindObjects", findResult);
	if (rv != CKR_OK)
		pk11error("C_FindObjectsFinal", rv);

	return list;
}

bool pkcs11::readAlwaysAuthenticate(CK_BBOOL *value)
{
	CK_RV rv;
	*value = CK_FALSE;
	CK_ATTRIBUTE attribute = { CKA_ALWAYS_AUTHENTICATE,
		value, sizeof(*value) };

	// An absent attribute has the PKCS#11 default value CK_FALSE.
	CALL_P11_C(p11slot.lib, C_GetAttributeValue, session, p11obj,
			&attribute, 1);
	if (rv == CKR_ATTRIBUTE_TYPE_INVALID) {
		*value = CK_FALSE;
		return true;
	}
	if (rv != CKR_OK) {
		// A failed read cannot establish that per-operation login is unnecessary.
		qWarning() << "Unable to read CKA_ALWAYS_AUTHENTICATE:"
			<< pk11errorString(rv);
		return false;
	}
	if (attribute.ulValueLen != sizeof(CK_BBOOL) ||
		(*value != CK_FALSE && *value != CK_TRUE)) {
		qWarning() << "Invalid CKA_ALWAYS_AUTHENTICATE value";
		return false;
	}
	return true;
}

int pkcs11::decrypt(int flen, const unsigned char *from,
			unsigned char *to, int tolen, unsigned long m)
{
	CK_MECHANISM mech;
	CK_ULONG size = tolen;
	CK_RV rv;
	CK_BBOOL alwaysAuthenticate;
	tkInfo info;

	if (session == CK_INVALID_HANDLE ||
		!readAlwaysAuthenticate(&alwaysAuthenticate))
		return -1;
	if (alwaysAuthenticate != CK_FALSE) {
		rv = tokenInfo(p11slot, &info);
		if (rv != CKR_OK) {
			qWarning() << "Unable to read token information:"
				<< pk11errorString(rv);
			return -1;
		}
	}

	memset(&mech, 0, sizeof(mech));
	mech.mechanism = m;

	CALL_P11_C(p11slot.lib, C_DecryptInit, session, &mech, p11obj);
	if (rv != CKR_OK) {
		qDebug() << "Error: C_DecryptInit:" << pk11errorString(rv);
		return -1;
	}
	if (alwaysAuthenticate != CK_FALSE) {
		bool authenticated = false;
		try {
			authenticated = contextLogin(info, ContextOperation::Decryption);
		} catch (const errorEx &err) {
			qWarning() << err.getString();
		} catch (enum open_result) {
			qWarning() << "PKCS#11 context authentication unavailable";
		}
		if (!authenticated) {
			// Closing the session also ends the initialized decrypt operation.
			try { closeSession(p11slot); } catch (...) { }
			return -1;
		}
	}
	CALL_P11_C(p11slot.lib, C_Decrypt, session,
			(CK_BYTE *)from, flen, to, &size);
	if (rv != CKR_OK) {
		qDebug() << "Error: C_Decrypt:" << pk11errorString(rv);
		return -1;
	}
	return size;
}

int pkcs11::encrypt(int flen, const unsigned char *from,
	unsigned char *to, int tolen, unsigned long m)
{
	CK_MECHANISM mech;
	CK_ULONG size = tolen;
	CK_RV rv;
	CK_BBOOL alwaysAuthenticate;
	tkInfo info;

	if (session == CK_INVALID_HANDLE ||
		!readAlwaysAuthenticate(&alwaysAuthenticate))
		return -1;
	if (alwaysAuthenticate != CK_FALSE) {
		rv = tokenInfo(p11slot, &info);
		if (rv != CKR_OK) {
			qWarning() << "Unable to read token information:"
				<< pk11errorString(rv);
			return -1;
		}
	}

	memset(&mech, 0, sizeof(mech));
	mech.mechanism = m;

	CALL_P11_C(p11slot.lib, C_SignInit, session, &mech, p11obj);
	if (rv != CKR_OK) {
		qDebug() << "Error: C_SignInit:" << pk11errorString(rv);
		return -1;
	}
	if (alwaysAuthenticate != CK_FALSE) {
		bool authenticated = false;
		try {
			authenticated = contextLogin(info, ContextOperation::Signature);
		} catch (const errorEx &err) {
			qWarning() << err.getString();
		} catch (enum open_result) {
			qWarning() << "PKCS#11 context authentication unavailable";
		}
		if (!authenticated) {
			// Closing the session also ends the initialized sign operation.
			try { closeSession(p11slot); } catch (...) { }
			return -1;
		}
	}
	CALL_P11_C(p11slot.lib, C_Sign, session,
			(CK_BYTE *)from, flen, to, &size);

	if (rv != CKR_OK) {
		qDebug() << "Error: C_Sign:"
			 << pk11errorString(rv);
		return -1;
	}
	return size;
}

static int rsa_privdata_free(RSA *rsa)
{
	pkcs11 *priv = (pkcs11*)RSA_get_app_data(rsa);
	delete priv;
	return 0;
}

static int rsa_encrypt(int flen, const unsigned char *from,
			unsigned char *to, RSA * rsa, int padding)
{
	pkcs11 *priv = (pkcs11*)RSA_get_app_data(rsa);
	const BIGNUM *n = NULL;

	if (padding != RSA_PKCS1_PADDING) {
		return -1;
	}
	RSA_get0_key(rsa, &n, NULL, NULL);
	return priv->encrypt(flen, from, to, BN_num_bytes(n), CKM_RSA_PKCS);
}

static int rsa_decrypt(int flen, const unsigned char *from,
			unsigned char *to, RSA * rsa, int padding)
{
	pkcs11 *priv = (pkcs11*)RSA_get_app_data(rsa);

	if (padding != RSA_PKCS1_PADDING) {
		return -1;
	}
	return priv->decrypt(flen, from, to, flen, CKM_RSA_PKCS);
}

static int dsa_privdata_free(DSA *dsa)
{
	pkcs11 *p11 = (pkcs11*)DSA_get_ex_data(dsa, 0);
	delete p11;
	return 0;
}

static DSA_SIG *dsa_sign(const unsigned char *dgst, int dlen, DSA *dsa)
{
	int len, rs_len;
	unsigned char rs_buf[128];
	pkcs11 *p11 = (pkcs11*)DSA_get_ex_data(dsa, 0);
	DSA_SIG *dsa_sig = DSA_SIG_new();
	BIGNUM *r, *s;

	// siglen is unsigned and can't cope with -1 as return value
	len = p11->encrypt(dlen, dgst, rs_buf, sizeof rs_buf, CKM_DSA);
	if (len & 0x01) // Must be even
		goto out;

	rs_len = len / 2;
	r = BN_bin2bn(rs_buf, rs_len, NULL);
	s = BN_bin2bn(rs_buf + rs_len, rs_len, NULL);
	DSA_SIG_set0(dsa_sig, r, s);
	if (r && s)
		return dsa_sig;
out:
	DSA_SIG_free(dsa_sig);
	ign_openssl_error();
	return NULL;
}

#ifndef OPENSSL_NO_EC

static void ec_privdata_free(EC_KEY *ec)
{
	pkcs11 *p11 = (pkcs11*)EC_KEY_get_ex_data(ec, 0);
	delete p11;
}

static int ec_sign_setup(EC_KEY *ec, BN_CTX *ctx, BIGNUM **kinvp, BIGNUM **rp)
{
	(void) ec;
	(void) ctx;
	(void) kinvp;
	(void) rp;
	return 1;
}

static ECDSA_SIG *ec_do_sign(const unsigned char *dgst, int dgst_len,
			 const BIGNUM *in_kinv, const BIGNUM *in_r, EC_KEY *ec)
{
	int len, rs_len;
	unsigned char rs_buf[512];
	ECDSA_SIG *ec_sig = ECDSA_SIG_new();
	pkcs11 *p11 = (pkcs11 *) EC_KEY_get_ex_data(ec, 0);
	BIGNUM *r, *s;

	(void) in_kinv;
	(void) in_r;

	// siglen is unsigned and can' cope with -1 as return value
	len = p11->encrypt(dgst_len, dgst, rs_buf, sizeof rs_buf, CKM_ECDSA);
	if (len & 0x01) // Must be even
		goto out;
	/* The buffer contains r and s concatenated
	 * Both of equal size
	 * pkcs-11v2-20.pdf chapter 12.13.1, page 232
	 */
	rs_len = len / 2;
	r = BN_bin2bn(rs_buf, rs_len, NULL);
	s = BN_bin2bn(rs_buf + rs_len, rs_len, NULL);
	ECDSA_SIG_set0(ec_sig, r, s);
	if (r && s)
		return ec_sig;

out:
	ECDSA_SIG_free(ec_sig);
	ign_openssl_error();
	return NULL;
}

static int ec_sign(int type, const unsigned char *dgst, int dlen,
			   unsigned char *sig, unsigned int *siglen,
			   const BIGNUM *kinv, const BIGNUM *r, EC_KEY *ec)
{
	ECDSA_SIG *ec_sig;
	int ret = 0;
	int len;

	(void) type;
	ec_sig = ec_do_sign(dgst, dlen, kinv, r, ec);
	if (!ec_sig)
		return 0;

	len = i2d_ECDSA_SIG(ec_sig, &sig);
	if (len <= 0)
		goto out;
	*siglen = len;
	ret = 1;
out:
	ECDSA_SIG_free(ec_sig);
	ign_openssl_error();
	return ret;
}

static EC_KEY_METHOD *setup_ec_key_meth()
{
	EC_KEY_METHOD *ec_key_meth;
	int (*ec_init_proc)(EC_KEY *key);
	void (*ec_finish_proc)(EC_KEY *key);
	int (*ec_copy_proc)(EC_KEY *dest, const EC_KEY *src);
	int (*ec_set_group_proc)(EC_KEY *key, const EC_GROUP *grp);
	int (*ec_set_private_proc)(EC_KEY *key, const BIGNUM *priv_key);
	int (*ec_set_public_proc)(EC_KEY *key, const EC_POINT *pub_key);

	ec_key_meth = EC_KEY_METHOD_new(EC_KEY_get_default_method());
	EC_KEY_METHOD_set_sign(ec_key_meth, ec_sign, ec_sign_setup, ec_do_sign);
	EC_KEY_METHOD_get_init(ec_key_meth, &ec_init_proc, &ec_finish_proc,
				&ec_copy_proc, &ec_set_group_proc,
				&ec_set_private_proc, &ec_set_public_proc);
	EC_KEY_METHOD_set_init(ec_key_meth, ec_init_proc, ec_privdata_free,
				ec_copy_proc, ec_set_group_proc,
				ec_set_private_proc, ec_set_public_proc);
	return ec_key_meth;
}


#if defined(EVP_PKEY_ED25519) && OPENSSL_VERSION_NUMBER < 0x40000000L

#include <openssl/engine.h>

static EVP_PKEY_METHOD *p11_eddsa_method;

// Shared between libressl and openssl
static int eng_idx = -1;
static int eng_finish(ENGINE *e)
{
	pkcs11 *p11 = (pkcs11 *)ENGINE_get_ex_data(e, eng_idx);
	delete p11;
	ENGINE_set_ex_data(e, eng_idx, NULL);
	return 1;
}

static int eng_pmeth_copy(EVP_PKEY_CTX *dst, const EVP_PKEY_CTX *src)
{
	void *p = EVP_PKEY_CTX_get_app_data((EVP_PKEY_CTX *)src);
	EVP_PKEY_CTX_set_app_data(dst,  p);
	return 1;
}

static int eddsa_eng_meths(ENGINE *e, EVP_PKEY_METHOD **m, const int **nids, int nid)
{
	static const int my_nids[] = {EVP_PKEY_ED25519 };
	(void)e;
	if (m) {
		switch (nid) {
		case EVP_PKEY_ED25519:
			*m = p11_eddsa_method;
			return 1;
		return 0;
	    }
	}
	if (nids) {
		*nids = my_nids;
		return ARRAY_SIZE(my_nids);
	}
	return -1;

}

static int eng_pmeth_sign_eddsa(EVP_MD_CTX *ctx,
			unsigned char *sig, size_t *siglen,
			const unsigned char *tbs, size_t tbslen)
{
	int len, ret = -1;
	unsigned char rs_buf[64];
	EVP_PKEY *pkey = EVP_PKEY_CTX_get0_pkey(EVP_MD_CTX_pkey_ctx(ctx));
	pkcs11 *p11 = (pkcs11 *)ENGINE_get_ex_data(EVP_PKEY_get0_engine(pkey), eng_idx);
	*siglen = EVP_PKEY_size(pkey);
	if (sig == NULL) {
	    // caller needs only size
	    ret = 1;
	    goto out;
	}

	// siglen is unsigned and can' cope with -1 as return value
	len = p11->encrypt(tbslen, tbs, rs_buf, sizeof rs_buf, CKM_EDDSA);
	if ((len & 0x01) || (*siglen != (size_t)len)) // Must be even
		goto out;
	memcpy(sig, rs_buf, len);
	*siglen = len;
	ret = 1;
 out:
	ign_openssl_error();
	return ret;
}

static int eng_pmeth_ctrl_eddsa(EVP_PKEY_CTX *, int type, int p1, void *p2)
{
	(void)p1;
	switch (type) {
	case EVP_PKEY_CTRL_MD:
		if (p2 == NULL || (const EVP_MD *)p2 == EVP_md_null())
		    return 1;
		ECerr(EC_F_PKEY_ECD_CTRL, EC_R_INVALID_DIGEST_TYPE);
		return 0;
	}
	qWarning() << "EC Don't call me" << type;
	return -2;
}
#endif
#endif

EVP_PKEY *pkcs11::getPrivateKey(EVP_PKEY *pub, CK_OBJECT_HANDLE obj)
{
	static RSA_METHOD *rsa_meth = NULL;
	static DSA_METHOD *dsa_meth = NULL;
#ifndef OPENSSL_NO_EC
	static EC_KEY_METHOD *ec_key_meth = NULL;
	EC_KEY *ec;
#if defined(EVP_PKEY_ED25519) && OPENSSL_VERSION_NUMBER < 0x40000000L
	static ENGINE *e = NULL;

	if (!e) {
		e = ENGINE_new();
		Q_CHECK_PTR(e);

		ENGINE_set_pkey_meths(e, eddsa_eng_meths);
		ENGINE_set_finish_function(e, eng_finish);
		if (eng_idx == -1)
			eng_idx = ENGINE_get_ex_new_index(0, NULL, NULL, NULL, 0);
		ENGINE_set_ex_data(e, eng_idx, NULL);
		// Why is engine attached to pubkey? I'm commenting it, as I do
		// not want it to be attached to RSA/DSA/EC
		//CRYPTO_add(&pub->references, 1, CRYPTO_LOCK_EVP_PKEY);
		//pub->engine = e;

		if (!p11_eddsa_method) {
			p11_eddsa_method = EVP_PKEY_meth_new(EVP_PKEY_ED25519,
					EVP_PKEY_FLAG_SIGCTX_CUSTOM);
			EVP_PKEY_meth_set_digestsign(p11_eddsa_method,
					eng_pmeth_sign_eddsa);
			EVP_PKEY_meth_set_ctrl(p11_eddsa_method,
					eng_pmeth_ctrl_eddsa, NULL);
			EVP_PKEY_meth_set_copy(p11_eddsa_method, eng_pmeth_copy);
		}
	}
#endif
#endif
	RSA *rsa;
	DSA *dsa;
	EVP_PKEY *evp = NULL;
	int keytype;

	p11slot.isValid();

	keytype = EVP_PKEY_id(pub);

	switch (EVP_PKEY_type(keytype)) {
	case EVP_PKEY_RSA:
		rsa = RSAPublicKey_dup(EVP_PKEY_get0_RSA(pub));
		openssl_error();
		if (!rsa_meth) {
			rsa_meth = RSA_meth_dup(RSA_get_default_method());
			RSA_meth_set_priv_enc(rsa_meth, rsa_encrypt);
			RSA_meth_set_priv_dec(rsa_meth, rsa_decrypt);
			RSA_meth_set_finish(rsa_meth, rsa_privdata_free);
		}
		p11obj = obj;
		RSA_set_method(rsa, rsa_meth);
		RSA_set_app_data(rsa, this);
		evp = EVP_PKEY_new();
		openssl_error();
		EVP_PKEY_assign_RSA(evp, rsa);
		break;
	case EVP_PKEY_DSA:
		dsa = DSAparams_dup(EVP_PKEY_get0_DSA(pub));
		openssl_error();
		if (!dsa_meth) {
			dsa_meth = DSA_meth_dup(DSA_get_default_method());
			DSA_meth_set_sign(dsa_meth, dsa_sign);
			DSA_meth_set_finish(dsa_meth, dsa_privdata_free);
		}
		p11obj = obj;
		DSA_set_method(dsa, dsa_meth);
		DSA_set_ex_data(dsa, 0, this);
		evp = EVP_PKEY_new();
		openssl_error();
		EVP_PKEY_assign_DSA(evp, dsa);
		break;
#ifndef OPENSSL_NO_EC
	case EVP_PKEY_EC:
		ec = EC_KEY_dup(EVP_PKEY_get0_EC_KEY(pub));
		openssl_error();
		if (!ec_key_meth) {
			ec_key_meth = setup_ec_key_meth();
		}
		p11obj = obj;
		EC_KEY_set_method(ec, ec_key_meth);
		EC_KEY_set_ex_data(ec, 0, this);
		evp = EVP_PKEY_new();
		openssl_error();
		EVP_PKEY_assign_EC_KEY(evp, ec);
		break;
#ifdef EVP_PKEY_ED25519
	case EVP_PKEY_ED25519:
		size_t len;
#if OPENSSL_VERSION_NUMBER < 0x40000000L
		if (ENGINE_get_ex_data(e, eng_idx))
			qWarning() << "We forgot to free the previous Card key.";
		ENGINE_set_ex_data(e, eng_idx, this);
		p11obj = obj;
		EVP_PKEY_get_raw_public_key(pub, NULL, &len);
		unsigned char *pubkey = (unsigned char *)OPENSSL_malloc(len);
		Q_CHECK_PTR(pubkey);
		EVP_PKEY_get_raw_public_key(pub, pubkey, &len);
		evp = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, e, pubkey, len);
		openssl_error();
		OPENSSL_free(pubkey);
		//EVP_PKEY_set1_engine(evp, e);
#else
		p11obj = obj;
		EVP_PKEY_get_raw_public_key(pub, NULL, &len);
		unsigned char *pubkey = (unsigned char *)OPENSSL_malloc(len);
		Q_CHECK_PTR(pubkey);
		EVP_PKEY_get_raw_public_key(pub, pubkey, &len);
		evp = EVP_PKEY_new_raw_public_key_ex(OSSL_LIB_CTX_get0_global_default(),
			"ED25519", NULL, pubkey, len);
		openssl_error();
		OPENSSL_free(pubkey);
#endif
		break;
#endif
#endif
	}
	return evp;
}
