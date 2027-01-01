/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2009 -2014 Christian Hohnstaedt.
 *
 * All rights reserved.
 */


#include "pki_scard.h"
#include "pass_info.h"
#include "pk11_attribute.h"
#include "exception.h"
#include "db_base.h"
#include "pkcs11.h"
#include "x509name.h"
#include "func.h"
#include "XcaProgress.h"

#include "XcaWarningCore.h"
#include "ui_SelectToken.h"

#include <QComboBox>
#include <QFileInfo>
#include <QIcon>
#include <QMap>
#include <QPushButton>
#include <QSharedPointer>
#include <QStyledItemDelegate>
#include <QThread>

#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <memory>

void pki_scard::init(void)
{
	ownPass = ptPin;
	pkiType = smartCard;
	isPub = false;
}

pki_scard::pki_scard(const QString &name)
	:pki_key(name)
{
	init();
}

QString pki_scard::getMsg(msg_type msg, int n) const
{
	/*
	 * We do not construct english sentences from fragments
	 * to allow proper translations.
	 *
	 * %1 will be replaced by the name of the smartcard
	 */
	switch (msg) {
	case msg_import: return tr("Successfully imported the token key '%1'");
	case msg_delete: return tr("Delete the %n token key(s): '%1'?", "", n);
	case msg_create: return tr("Successfully created the token key '%1'");
	}
	return pki_base::getMsg(msg);
}

QSqlError pki_scard::insertSqlData()
{
	XSqlQuery q;
	QSqlError e = pki_key::insertSqlData();
	if (e.isValid())
		return e;

	SQL_PREPARE(q, "INSERT INTO tokens (item, card_manufacturer, card_serial, "
					"card_model, card_label, slot_label, "
					"object_id) "
		  "VALUES (?, ?, ?, ?, ?, ?, ?)");
	q.bindValue(0, sqlItemId);
	q.bindValue(1, card_manufacturer);
	q.bindValue(2, card_serial);
	q.bindValue(3, card_model);
	q.bindValue(4, card_label);
	q.bindValue(5, slot_label);
	q.bindValue(6, object_id);
	q.exec();
	e = q.lastError();
	if (e.isValid())
		return e;
	SQL_PREPARE(q, "INSERT INTO token_mechanism (item, mechanism) "
		  "VALUES (?, ?)");
	q.bindValue(0, sqlItemId);
	foreach(CK_MECHANISM_TYPE m, mech_list) {
		q.bindValue(1, QVariant((uint)m));
		q.exec();
	}
	return q.lastError();
}

void pki_scard::restoreSql(const QSqlRecord &rec)
{
	pki_key::restoreSql(rec);
	card_manufacturer = rec.value(VIEW_tokens_card_manufacturer).toString();
	card_serial = rec.value(VIEW_tokens_card_serial).toString();
	card_model = rec.value(VIEW_tokens_card_model).toString();
	card_label = rec.value(VIEW_tokens_card_label).toString();
	slot_label = rec.value(VIEW_tokens_slot_label).toString();
	object_id = rec.value(VIEW_tokens_object_id).toString();
	card_manufacturer = rec.value(VIEW_tokens_card_manufacturer).toString();
	isPub = false;
	qDebug() << card_manufacturer <<card_serial<<card_model<<card_label<<slot_label<<object_id;
}

QSqlError pki_scard::deleteSqlData()
{
	XSqlQuery q;
	QSqlError e = pki_key::deleteSqlData();
	if (e.isValid())
		return e;
	SQL_PREPARE(q, "DELETE FROM tokens WHERE item=?");
	q.bindValue(0, sqlItemId);
	q.exec();
	e = q.lastError();
	if (e.isValid())
		return e;
	SQL_PREPARE(q, "DELETE FROM token_mechanism WHERE item=?");
	q.bindValue(0, sqlItemId);
	q.exec();
	return q.lastError();
}

static BIGNUM *attribute2bignum(pkcs11 &p11, CK_OBJECT_HANDLE object, unsigned long attr)
{
	pk11_attr_data bn(attr);
	p11.loadAttribute(bn, object);
	return bn.getBignum();
}

static QByteArray attribute2bytearray(pkcs11 &p11, CK_OBJECT_HANDLE object, unsigned long attr)
{
	pk11_attr_data bn(attr);
	p11.loadAttribute(bn, object);
	return bn.getData();
}

EVP_PKEY *pki_scard::load_pubkey(pkcs11 &p11, CK_OBJECT_HANDLE object,
				std::optional<CK_KEY_TYPE> expectedType) const
{
	unsigned long keytype;
	int ossl_keytype = NID_undef;
	EVP_PKEY *pkey = NULL;

	pk11_attr_ulong type(CKA_KEY_TYPE);
	p11.loadAttribute(type, object);
	if (type.getAttribute()->ulValueLen != sizeof(CK_KEY_TYPE))
		throw errorEx(tr("Invalid token key type attribute."));
	keytype = type.getValue();
	// Check the type before choosing which attributes to read. In particular,
	// CKA_VALUE on a private DSA object is not a public parameter.
	if (expectedType && keytype != *expectedType)
		throw errorEx(tr("The token key type does not match the stored key."));

	QMap<const char *, BIGNUM*> params;
	QSharedPointer<OSSL_PARAM_BLD> bld(OSSL_PARAM_BLD_new(),
				OSSL_PARAM_BLD_free);
	Q_CHECK_PTR(bld.get());

	switch (keytype) {
	case CKK_RSA: {
		// Read both attributes before allocating either BIGNUM.
		pk11_attr_data exponent(CKA_PUBLIC_EXPONENT), modulus(CKA_MODULUS);
		p11.loadAttribute(exponent, object);
		p11.loadAttribute(modulus, object);
		params[OSSL_PKEY_PARAM_RSA_E] = exponent.getBignum();
		params[OSSL_PKEY_PARAM_RSA_N] = modulus.getBignum();
		ossl_keytype = EVP_PKEY_RSA;
		break;
	}
	case CKK_DSA:
		params[OSSL_PKEY_PARAM_FFC_P] = attribute2bignum(p11, object, CKA_PRIME);
		params[OSSL_PKEY_PARAM_FFC_Q] = attribute2bignum(p11, object, CKA_SUBPRIME);
		params[OSSL_PKEY_PARAM_FFC_G] = attribute2bignum(p11, object, CKA_BASE);
		params[OSSL_PKEY_PARAM_PUB_KEY] = attribute2bignum(p11, object, CKA_VALUE);
		ossl_keytype = EVP_PKEY_DSA;
		break;
#ifndef OPENSSL_NO_EC
	case CKK_EC: {
		QByteArray ba;

		ba = attribute2bytearray(p11, object, CKA_EC_PARAMS);
		EC_GROUP *group = (EC_GROUP *)
			d2i_bytearray(D2I_VOID(d2i_ECPKParameters), ba);
		if (!group || (expectedType && !ba.isEmpty())) {
			EC_GROUP_free(group);
			throw errorEx(tr("Invalid token EC parameters."));
		}
		int nid = EC_GROUP_get_curve_name(group);
		EC_GROUP_free(group);
		if (nid == NID_undef)
			throw errorEx(tr("Unknown token EC curve."));
		pki_openssl_error();

		pk11_attr_data pt(CKA_EC_POINT);
		p11.loadAttribute(pt, object);
		ba = pt.getData();
		ASN1_OCTET_STRING *os = (ASN1_OCTET_STRING *)
			d2i_bytearray(D2I_VOID(d2i_ASN1_OCTET_STRING), ba);
		if (!os || (expectedType && !ba.isEmpty())) {
			ASN1_OCTET_STRING_free(os);
			throw errorEx(tr("Invalid token EC point."));
		}
		pki_openssl_error();

		OSSL_PARAM_BLD_push_utf8_string(bld.get(),
			OSSL_PKEY_PARAM_GROUP_NAME, OBJ_nid2sn(nid), 0);
		OSSL_PARAM_BLD_push_octet_string(bld.get(),
			OSSL_PKEY_PARAM_PUB_KEY, ASN1_STRING_get0_data(os),
			ASN1_STRING_length(os));
		OSSL_PARAM *pa = OSSL_PARAM_BLD_to_param(bld.get());
		EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
		if (ctx && EVP_PKEY_fromdata_init(ctx) > 0)
			EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, pa);
		EVP_PKEY_CTX_free(ctx);
		OSSL_PARAM_free(pa);
		ASN1_OCTET_STRING_free(os);
		pki_openssl_error();
		return pkey;
	}
#ifdef EVP_PKEY_ED25519
	case CKK_EC_EDWARDS: {
		QByteArray ba;
		ASN1_OCTET_STRING *os;
		pk11_attr_data grp(CKA_EC_PARAMS);
		p11.loadAttribute(grp, object);
		pk11_attr_data pt(CKA_EC_POINT);
		p11.loadAttribute(pt, object);
		ba = pt.getData();
		os = (ASN1_OCTET_STRING *)
			d2i_bytearray(D2I_VOID(d2i_ASN1_OCTET_STRING), ba);
		pki_openssl_error();
		pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL,
			(const uint8_t *)ASN1_STRING_get0_data(os),
			ASN1_STRING_length(os));
		pki_openssl_error();
		ASN1_OCTET_STRING_free(os);
		pki_openssl_error();
		break;
	}
#endif
#endif
	default:
		throw errorEx(QString("Unsupported CKA_KEY_TYPE: %1\n").arg(keytype));
	}
	pki_openssl_error();
	if (!pkey && ossl_keytype != NID_undef)
		pkey = fromParamData(bld, params, ossl_keytype);
	return pkey;
}

void pki_scard::load_token(pkcs11 &p11, CK_OBJECT_HANDLE object)
{
	tkInfo ti = p11.tokenInfo();
	card_label = ti.label();
	card_manufacturer = ti.manufacturerID();
	card_serial = ti.serial();
	card_model = ti.model();
	pkiSource = token;
	isPub = false;

	pk11_attr_data id(CKA_ID);
	p11.loadAttribute(id, object);
	if (id.getAttribute()->ulValueLen > 0) {
		object_id = QString(id.getData().toHex());
	}

	try {
		pk11_attr_data label(CKA_LABEL);
		p11.loadAttribute(label, object);
		slot_label = label.getText();
	} catch (errorEx &err) {
		qDebug() << "No PubKey Label:" << err.getString();
		// ignore
	}
	if (slot_label.isEmpty()) {
		try{
			x509name xn;

			pk11_attr_data subj(CKA_SUBJECT);
			p11.loadAttribute(subj, object);
			QByteArray der = subj.getData();
			xn.d2i(der);
			slot_label = xn.getMostPopular();
			pki_openssl_error();
		} catch (errorEx &err) {
			qDebug() << "No Pubkey Subject:" << err.getString();
			// ignore
		}
	}
	EVP_PKEY *pkey = load_pubkey(p11, object);
	if (pkey) {
		if (key)
			EVP_PKEY_free(key);
		key = pkey;
	}
	setIntName(slot_label);
	pki_openssl_error();
}

pk11_attr_data pki_scard::getIdAttr() const
{
	pk11_attr_data id(CKA_ID);
	if (object_id.isEmpty())
		return id;

	QByteArray val = QByteArray::fromHex(object_id.toLocal8Bit());
	id.setValue(reinterpret_cast<const unsigned char*>(val.constData()), val.length());
	return id;
}

void pki_scard::deleteFromToken()
{
	slotid slot;

	if (!prepare_card(&slot))
		return;
	deleteFromToken(slot);
}

pk11_attlist pki_scard::objectAttributesNoId(EVP_PKEY *pk, bool priv) const
{
	QByteArray ba;
	EC_GROUP *group = nullptr;

	pk11_attlist attrs(pk11_attr_ulong(CKA_CLASS,
			priv ? CKO_PRIVATE_KEY : CKO_PUBLIC_KEY));

	switch (EVP_PKEY_type(EVP_PKEY_id(pk))) {
	case EVP_PKEY_RSA:
		attrs << pk11_attr_ulong(CKA_KEY_TYPE, CKK_RSA) <<
			pk11_attr_data(CKA_MODULUS, BignumParam(OSSL_PKEY_PARAM_RSA_N)) <<
			pk11_attr_data(CKA_PUBLIC_EXPONENT, BignumParam(OSSL_PKEY_PARAM_RSA_E));
		break;
	case EVP_PKEY_DSA:
		attrs << pk11_attr_ulong(CKA_KEY_TYPE, CKK_DSA) <<
			pk11_attr_data(CKA_PRIME, BignumParam(OSSL_PKEY_PARAM_FFC_P)) <<
			pk11_attr_data(CKA_SUBPRIME, BignumParam(OSSL_PKEY_PARAM_FFC_Q)) <<
			pk11_attr_data(CKA_BASE, BignumParam(OSSL_PKEY_PARAM_FFC_G));
		break;
#ifndef OPENSSL_NO_EC
	case EVP_PKEY_EC:
		group = EC_GROUP_new_by_curve_name(ecParamNid());
		if (group) {
			ba = i2d_bytearray(I2D_VOID(i2d_ECPKParameters), group);
			EC_GROUP_free(group);
		}
		attrs << pk11_attr_ulong(CKA_KEY_TYPE, CKK_EC) <<
			pk11_attr_data(CKA_EC_PARAMS, ba);
		break;
#ifdef EVP_PKEY_ED25519
	case EVP_PKEY_ED25519:
		attrs << pk11_attr_ulong(CKA_KEY_TYPE, CKK_EC_EDWARDS);
		// should it also return params, somehow?
		break;
#endif
#endif
	default:
		throw errorEx(QString("Unknown Keytype %d")
				.arg(EVP_PKEY_type(EVP_PKEY_id(pk))));

	}
	return attrs;
}

pk11_attlist pki_scard::objectAttributes(bool priv) const
{

	pk11_attlist attrs = objectAttributesNoId(key, priv);
	attrs << getIdAttr();
	return attrs;
}

bool pki_scard::deleteFromToken(const slotid &slot)
{
	pkcs11 p11;
	p11.startSession(slot, true);

	const tkInfo ti = p11.tokenInfo();
	QString entry = getIntName().simplified();
	if (entry.isEmpty())
		entry = tr("Unnamed key");
	const QByteArray id = getIdAttr().getData();
	if (!id.isEmpty())
		entry = tr("%1 (CKA_ID %2)").arg(entry,
			QString::fromLatin1(id.toHex().toUpper()));

	const QString question = tr(
		"Delete all matching private and public keys from token '%1'?\n\n"
		"Selected entry\n%2\n\n"
		"You may permanently lose access to the private key and associated certificates.")
		.arg(ti.displayName(), entry);
	if (!XCA_CONFIRM_TOKEN_DELETION(question))
		return false;

	if (!p11.tokenLoginForModification())
		return false;

	pk11_attlist atts = objectAttributes(true);
	QList<CK_OBJECT_HANDLE> priv_objects = p11.objectList(atts);
	atts = objectAttributes(false);
	QList<CK_OBJECT_HANDLE> pub_objects = p11.objectList(atts);

	int deleted = p11.deleteObjects(priv_objects);
	deleted += p11.deleteObjects(pub_objects);
	return deleted > 0;
}

int pki_scard::renameOnToken(const slotid &slot, const QString &name)
{
	pkcs11 p11;
	p11.startSession(slot, true);
	QList<CK_OBJECT_HANDLE> objs;

	if (!p11.tokenLoginForModification())
		return 0;
	pk11_attr_data label(CKA_LABEL, name.toUtf8());

	/* Private key */
	pk11_attlist attrs = objectAttributes(true);

	objs = p11.objectList(attrs);
	if (!objs.count())
		return 0;
	p11.storeAttribute(label, objs[0]);

	/* Public key */
	attrs = objectAttributes(false);
	objs = p11.objectList(attrs);
	if (objs.count())
		p11.storeAttribute(label, objs[0]);

	return 1;
}

struct pki_scard::KeyDestination {
	pk11_attr_data id;
	tkInfo token;
	bool fixed;
	QString description;

	void check(const pkcs11 &p11) const
	{
		if (!fixed)
			return;
		if (!token.sameToken(p11.tokenInfo()))
			throw errorEx(pki_scard::tr("The selected token has changed."));
		p11.checkFixedKeyId(id, description);
	}

	void authorize(pkcs11 &p11, const slotid &slot) const
	{
		// Fixed destinations are selected before opening the write session.
		if (fixed)
			p11.startSession(slot, true);
		check(p11);
		if (!p11.tokenLoginForModification())
			throw errorEx();
		// Login may reveal private objects hidden during selection.
		check(p11);
	}
};

void pki_scard::store_token(const slotid &slot, EVP_PKEY *pkey)
{
	QByteArray ba;
	pk11_attlist pub_atts;
	pk11_attlist priv_atts;
	QList<CK_OBJECT_HANDLE> objects;

	pub_atts = objectAttributesNoId(pkey, false);
	priv_atts = objectAttributesNoId(pkey, true);

	pkcs11 p11;
	const tkInfo ti = p11.tokenInfo(slot);
	const bool fixed = !ti.fixed_ids().isEmpty();
	p11.startSession(slot, !fixed);
	if (!ti.sameToken(p11.tokenInfo()))
		throw errorEx(tr("The selected token has changed."));

	QList<CK_OBJECT_HANDLE> objs = p11.objectList(pub_atts);
	if (objs.count() == 0)
		objs = p11.objectList(priv_atts);
	if (objs.count() != 0) {
		XCA_INFO(tr("This Key is already on the token"));
		load_token(p11, objs[0]);
		return;
	}
	if (fixed)
		p11.closeSession(slot);
	const auto destination = select_id(p11, slot, ti);
	const auto &new_id = destination.id;

	pub_atts << new_id <<
		pk11_attr_bool(CKA_TOKEN, true) <<
		pk11_attr_data(CKA_LABEL, getIntName().toUtf8()) <<
		pk11_attr_bool(CKA_PRIVATE, false) <<
		pk11_attr_bool(CKA_WRAP, true) <<
		pk11_attr_bool(CKA_ENCRYPT, true) <<
		pk11_attr_bool(CKA_VERIFY, true);

	priv_atts << new_id <<
		pk11_attr_bool(CKA_TOKEN, true) <<
		pk11_attr_data(CKA_LABEL, desc.toUtf8()) <<
		pk11_attr_bool(CKA_PRIVATE, true) <<
		pk11_attr_bool(CKA_UNWRAP, true) <<
		pk11_attr_bool(CKA_DECRYPT, true) <<
		pk11_attr_bool(CKA_SIGN, true);

	switch (EVP_PKEY_type(EVP_PKEY_id(pkey))) {
	case EVP_PKEY_RSA:
		priv_atts <<
		pk11_attr_data(CKA_PRIVATE_EXPONENT, BignumParam(OSSL_PKEY_PARAM_RSA_D)) <<
		pk11_attr_data(CKA_PRIME_1, BignumParam(OSSL_PKEY_PARAM_RSA_FACTOR1)) <<
		pk11_attr_data(CKA_PRIME_2, BignumParam(OSSL_PKEY_PARAM_RSA_FACTOR2)) <<
		pk11_attr_data(CKA_EXPONENT_1, BignumParam(OSSL_PKEY_PARAM_RSA_EXPONENT1)) <<
		pk11_attr_data(CKA_EXPONENT_2, BignumParam(OSSL_PKEY_PARAM_RSA_EXPONENT2)) <<
		pk11_attr_data(CKA_COEFFICIENT, BignumParam(OSSL_PKEY_PARAM_RSA_COEFFICIENT1));
		break;
	case EVP_PKEY_DSA:
		priv_atts << pk11_attr_data(CKA_VALUE, BignumParam(OSSL_PKEY_PARAM_PRIV_KEY));
		pub_atts << pk11_attr_data(CKA_VALUE, BignumParam(OSSL_PKEY_PARAM_PUB_KEY));
		break;
#ifndef OPENSSL_NO_EC
	case EVP_PKEY_EC: {
		/* Public Key */
		QByteArray ba = QByteArrayParam(OSSL_PKEY_PARAM_EC_GENERATOR);
		ASN1_OCTET_STRING *os = ASN1_OCTET_STRING_new();
		ASN1_STRING_set(os, ba.data(), ba.size());
		ba = i2d_bytearray(I2D_VOID(i2d_ASN1_OCTET_STRING), os);
		ASN1_OCTET_STRING_free(os);
		pki_openssl_error();
		pub_atts << pk11_attr_data(CKA_EC_POINT, ba);

		/* Private key */
		priv_atts << pk11_attr_data(CKA_VALUE, BignumParam(OSSL_PKEY_PARAM_PRIV_KEY));
		break;
	}
#endif
	default:
		throw errorEx(QString("Unknown Keytype %d")
				.arg(EVP_PKEY_id(pkey)));

	}

	destination.authorize(p11, slot);
	try {
		p11.createObject(pub_atts);
	} catch (errorEx &e) {
		XCA_ERROR(e);
	}
	p11.createObject(priv_atts);

	pub_atts.reset();

	pub_atts = objectAttributesNoId(pkey, false);
	pub_atts << new_id;

	objs = p11.objectList(pub_atts);
	if (objs.count() == 0)
		throw errorEx(tr("Unable to find copied key on the token"));

	load_token(p11, objs[0]);
}

QList<int> pki_scard::possibleHashNids()
{
	QList<int> nids;

	if (!Settings["only_token_hashes"])
		return pki_key::possibleHashNids();

	foreach(CK_MECHANISM_TYPE mechanism, mech_list) {
		switch (EVP_PKEY_type(getKeyType())) {
		case EVP_PKEY_RSA:
			switch (mechanism) {
			case CKM_MD5_RSA_PKCS:    nids << NID_md5; break;
			case CKM_RIPEMD160_RSA_PKCS: nids << NID_ripemd160; break;
			case CKM_SHA1_RSA_PKCS:   nids << NID_sha1; break;
			case CKM_SHA256_RSA_PKCS: nids << NID_sha256; break;
			case CKM_SHA384_RSA_PKCS: nids << NID_sha384; break;
			case CKM_SHA512_RSA_PKCS: nids << NID_sha512; break;
			}
			break;
		case EVP_PKEY_DSA:
			switch (mechanism) {
			case CKM_DSA_SHA1:        nids << NID_sha1; break;
			}
			break;
#ifndef OPENSSL_NO_EC
		case EVP_PKEY_EC:
			switch (mechanism) {
			case CKM_ECDSA_SHA1:      nids << NID_sha1; break;
			}
			break;
#endif
		}
	}
	if (nids.count() == 0) {
		switch (EVP_PKEY_type(getKeyType())) {
		case EVP_PKEY_RSA:
			nids << NID_md5 << NID_sha1 << NID_sha256 <<
				NID_sha384 << NID_sha512 << NID_ripemd160;
			break;
		case EVP_PKEY_DSA:
#ifndef OPENSSL_NO_EC
		case EVP_PKEY_EC:
#endif
			nids << NID_sha1;
			break;
		}
	}
	return nids;
}

bool pki_scard::find_key_on_card(slotid *slot) const
{
	pkcs11 p11;
	slotid sl;

	pk11_attlist cls(pk11_attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY));
	cls << getIdAttr();

	foreach(sl, p11.getSlotList()) {
		pkcs11 p11sess;
		p11sess.startSession(sl);

		foreach(CK_OBJECT_HANDLE object, p11sess.objectList(cls)) {
			EVP_PKEY *pkey = load_pubkey(p11sess, object);
			bool match = EVP_PKEY_eq(key, pkey) == 1;
			EVP_PKEY_free(pkey);

			if (match) {
				*slot = sl;
				return true;
			}
		}
	}
	return false;
}

/* Assures the correct card is inserted and
 * returns the slot ID in slot true on success */
bool pki_scard::prepare_card(slotid *slot) const
{
	if (!pkcs11::libraries.loaded())
		return false;

	QString msg = tr("Please insert card: %1 %2 [%3] with Serial: %4").
			arg(card_manufacturer).arg(card_model).
			arg(card_label).arg(card_serial);
	do {
		try {
			if (find_key_on_card(slot))
				return true;
		} catch (errorEx &err) {
			qDebug() << "find_key_on_card:" << err.getString();
		} catch (...) {
			qDebug() << "find_key_on_card exception";
		}
	} while (XCA_RETRY_TOKEN_LOOKUP(msg));
	return false;
}

class keygenThread: public QThread
{
public:
	errorEx err;
	const keyjob task;
	QString name;
	pkcs11 *p11;
	pk11_attr_data id;
	CK_OBJECT_HANDLE publicObject = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE privateObject = CK_INVALID_HANDLE;

	keygenThread(const keyjob &t, const QString &n, pkcs11 *_p11,
				const pk11_attr_data &_id)
		: QThread(), task(t), name(n), p11(_p11), id(_id) { }

	void run()
	{
		try {
			id = p11->generateKey(name, task.ktype.mech, task.size,
						task.ec_nid, id, task.policy, &publicObject,
						&privateObject);
		} catch (errorEx &e) {
			err = e;
		}
	}
};

static QString visibleKeyType(CK_KEY_TYPE type)
{
	switch (type) {
	case CKK_RSA: return "RSA";
	case CKK_EC: return "EC";
	case CKK_DSA: return "DSA";
	case CKK_EC_EDWARDS: return "Edwards";
	case CK_UNAVAILABLE_INFORMATION: return pki_scard::tr("unknown type");
	default: return QString("CKA_KEY_TYPE 0x%1").arg(type, 0, 16);
	}
}

static QString keyVisibility(const pkcs11::DestinationInfo &info)
{
	const auto &pub = info.publicKeys;
	const auto &priv = info.privateKeys;
	if (pub.count < 0 || priv.count < 0)
		return pki_scard::tr("Key status unknown");
	QStringList lines;
	if (pub.count == 1)
		lines << pki_scard::tr("Visible public key (%1)").arg(visibleKeyType(pub.type));
	else if (pub.count > 1)
		lines << pki_scard::tr("%1 visible public keys").arg(pub.count);
	if (priv.count == 1)
		lines << pki_scard::tr("Visible private key (%1)").arg(visibleKeyType(priv.type));
	else if (priv.count > 1)
		lines << pki_scard::tr("%1 visible private keys").arg(priv.count);
	return lines.isEmpty() ? pki_scard::tr("No visible keys") : lines.join('\n');
}

static QString certificateVisibility(const pkcs11::DestinationInfo &info)
{
	if (info.certificates < 0)
		return pki_scard::tr("Certificate status unknown");
	if (!info.certificates)
		return pki_scard::tr("No visible certificates");
	QStringList lines;
	if (info.storedCertificates == 1)
		lines << pki_scard::tr("Visible stored certificate");
	else if (info.storedCertificates > 1)
		lines << pki_scard::tr("%1 visible stored certificates").arg(info.storedCertificates);
	if (info.sessionCertificates == 1)
		lines << pki_scard::tr("Visible session certificate");
	else if (info.sessionCertificates > 1)
		lines << pki_scard::tr("%1 visible session certificates").arg(info.sessionCertificates);
	const int unknown = info.certificates - info.storedCertificates - info.sessionCertificates;
	if (unknown == 1)
		lines << pki_scard::tr("Visible certificate with unknown storage");
	else if (unknown > 1)
		lines << pki_scard::tr("%1 visible certificates with unknown storage").arg(unknown);
	return lines.join('\n');
}

namespace {
// Keep the status in the popup separate from the destination name used
// by the write-time check. Reserve the icon column even for undecorated rows.
class SlotDelegate : public QStyledItemDelegate
{
public:
	using QStyledItemDelegate::QStyledItemDelegate;

	void initStyleOption(QStyleOptionViewItem *option, const QModelIndex &index) const override
	{
		QStyledItemDelegate::initStyleOption(option, index);
		option->features |= QStyleOptionViewItem::HasDecoration;
		QString status = index.data(Qt::ToolTipRole).toString();
		if (!status.isEmpty())
			option->text += status.prepend('\n').replace('\n', QChar::LineSeparator);
	}
};

struct SlotSummary {
	bool known = false;
	bool publicKey = false;
	bool privateKey = false;
	bool certificate = false;
};

// Inspect the three relevant classes once, independent of the number of slots.
// The list is advisory. Selection and authorization always query the ID again.
QMap<QByteArray, SlotSummary> slotOverview(const slotid &slot, const tkInfo &token,
						const QList<tkInfo::FixedId> &ids)
{
	QMap<QByteArray, SlotSummary> rows;
	pkcs11 preview;
	try {
		preview.startSession(slot, false);
		if (!token.sameToken(preview.tokenInfo()))
			return {};
		for (const auto &item : ids)
			rows[item.id].known = true;
		for (auto type : {CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKO_CERTIFICATE}) {
			pk11_attlist attrs(pk11_attr_ulong(CKA_CLASS, type));
			for (auto object : preview.objectList(attrs)) {
				if (!slot.p11()->C_GetAttributeValue)
					return {};
				pk11_attr_data id(CKA_ID);
				preview.loadAttribute(id, object);
				auto row = rows.find(id.getData());
				if (row == rows.end())
					continue;
				if (type == CKO_PUBLIC_KEY)
					row->publicKey = true;
				else if (type == CKO_PRIVATE_KEY)
					row->privateKey = true;
				else
					row->certificate = true;
			}
		}
		if (!token.sameToken(preview.tokenInfo()))
			return {};
	} catch (const errorEx &) {
		// An incomplete inventory cannot establish absence for any slot.
		return {};
	}
	return rows;
}

void setSlotSummary(QComboBox *box, int index, const SlotSummary &row)
{
	QStringList lines;
	QIcon icon;
	if (!row.known) {
		lines << pki_scard::tr("Slot status unknown");
		icon = QIcon(":/warnIco");
	} else {
		if (row.publicKey)
			lines << pki_scard::tr("Visible public key");
		if (row.privateKey)
			lines << pki_scard::tr("Visible private key");
		if (row.certificate)
			lines << pki_scard::tr("Visible certificate");
		if (row.publicKey || row.privateKey)
			icon = QIcon(":/keyImg");
		else if (row.certificate)
			icon = QIcon(":/certImg");
		else
			lines << pki_scard::tr("No visible keys or certificates");
	}
	const QString description = lines.join('\n');
	box->setItemIcon(index, icon);
	box->setItemData(index, description, Qt::ToolTipRole);
	box->setItemData(index, description, Qt::AccessibleDescriptionRole);
}
}

pki_scard::KeyDestination pki_scard::select_id(const pkcs11 &p11,
					const slotid &slot, const tkInfo &ti) const
{
	const auto ids = ti.fixed_ids();
	if (ids.isEmpty())
		return { p11.findUniqueID(CKO_PUBLIC_KEY), ti, false, {} };

	QDialog dialog;
	Ui::SelectToken ui;
	ui.setupUi(&dialog);
	dialog.setWindowTitle(XCA_TITLE);
	ui.image->setPixmap(QPixmap(":scardImg"));
	ui.TextLabel6->setText(tr("Key destination"));
	ui.TextLabel1->setTextFormat(Qt::PlainText);
	ui.TextLabel1->setText(ti.displayName());
	ui.tokenBox->setIconSize(QSize(26, 18));
	ui.tokenBox->setItemDelegate(new SlotDelegate(ui.tokenBox));
	ui.tokenBox->setAccessibleName(tr("Key slot"));
	ui.tokenBox->addItem(tr("Select a key slot"));
	for (const auto &item : ids)
		ui.tokenBox->addItem(tr("%1 (CKA_ID %2)").arg(item.name,
			QString::fromLatin1(item.id.toHex().toUpper())), item.id);
	auto overview = [box = ui.tokenBox, &slot, &ti, &ids]() {
		const auto rows = slotOverview(slot, ti, ids);
		for (int i = 1; i < box->count(); ++i)
			setSlotSummary(box, i, rows.value(box->itemData(i).toByteArray()));
	};
	overview();
	auto *context = new QLabel(&dialog);
	context->setTextFormat(Qt::PlainText);
	context->setAlignment(Qt::AlignCenter);
	context->setText(tr("%1 (PKCS#11 slot %2)").arg(
		QFileInfo(slot.lib->filename()).fileName(), QString::number(slot.id)));
	ui.verticalLayout->insertWidget(ui.verticalLayout->indexOf(ui.tokenBox), context);
	int row = ui.verticalLayout->indexOf(ui.tokenBox) + 1;
	auto *key = new QLabel(&dialog);
	auto *cert = new QLabel(&dialog);
	key->setObjectName("keyStatus");
	cert->setObjectName("certificateStatus");
	for (auto *label : {key, cert}) {
		label->setTextFormat(Qt::PlainText);
		ui.verticalLayout->insertWidget(row++, label);
	}
	auto *hint = new QLabel(tr("Some objects may be hidden until login. "
				"XCA checks again before writing."), &dialog);
	hint->setWordWrap(true);
	ui.verticalLayout->insertWidget(row, hint);

	auto *refresh = ui.buttonBox->addButton(tr("Refresh"), QDialogButtonBox::ActionRole);
	refresh->setObjectName("refreshDestination");
	refresh->setAutoDefault(false);
	auto *ok = ui.buttonBox->button(QDialogButtonBox::Ok);
	auto update = [box = ui.tokenBox, &slot, &ti, key, cert, refresh, ok]() {
		const QByteArray id = box->currentData().toByteArray();
		ok->setEnabled(!id.isEmpty());
		refresh->setEnabled(!id.isEmpty());
		if (id.isEmpty()) {
			key->clear();
			cert->clear();
			return;
		}
		const auto info = pkcs11::observeDestination(slot, ti, id);
		key->setText(keyVisibility(info));
		cert->setText(certificateVisibility(info));
		if (info.publicKeys.count < 0 || info.privateKeys.count < 0 || info.certificates < 0) {
			// A token change can invalidate the entire snapshot.
			for (int i = 1; i < box->count(); ++i)
				setSlotSummary(box, i, {});
		} else {
			setSlotSummary(box, box->currentIndex(), {true, info.publicKeys.count > 0,
					info.privateKeys.count > 0, info.certificates > 0});
		}
	};
	connect(ui.tokenBox, QOverload<int>::of(&QComboBox::currentIndexChanged),
			&dialog, update);
	connect(refresh, &QPushButton::clicked, &dialog, [overview, update]() {
		overview();
		update();
	});
	update();
	if (dialog.exec() != QDialog::Accepted)
		throw errorEx();
	const QByteArray id = ui.tokenBox->currentData().toByteArray();
	if (id.isEmpty())
		throw errorEx();
	return { pk11_attr_data(CKA_ID, id), ti, true, ui.tokenBox->currentText() };
}

void pki_scard::generate(const keyjob &task)
{
	pk11_attlist atts;
	if (!task.policy.valid())
		throw errorEx(tr("Invalid token key policy"));

	pkcs11 p11;
	const tkInfo ti = p11.tokenInfo(task.slot);
	const bool hsm = pkcs11::isYubiHsmToken(task.slot, ti);
	if (hsm && task.ktype.mech != CKM_RSA_PKCS_KEY_PAIR_GEN)
		throw errorEx(tr("Only RSA signing key generation is supported on YubiHSM."));
	if (task.policy.explicitPolicy())
		pkcs11::checkGenerationPolicy(task.slot, ti, task.policy);
	if (ti.fixed_ids().isEmpty()) {
		p11.startSession(task.slot, true);
		if (!ti.sameToken(p11.tokenInfo()))
			throw errorEx(tr("The selected token has changed."));
		if (hsm && !p11.tokenLoginForModification())
			throw errorEx();
		p11.getRandom();
	}
	const KeyDestination destination = hsm ?
		KeyDestination{p11.findUniqueHsmId(), ti, false, {}} :
		select_id(p11, task.slot, ti);
	if (!hsm)
		destination.authorize(p11, task.slot);
	if (destination.fixed)
		p11.getRandom();

	XcaProgress progress;
	keygenThread kt(task, getIntName(), &p11, destination.id);
	kt.start();
	while (!kt.wait(20)) {
		progress.increment();
	}
	if (!kt.err.isEmpty())
		throw errorEx(kt.err);
	if (hsm) {
		try {
			if (kt.publicObject == CK_INVALID_HANDLE ||
				kt.privateObject == CK_INVALID_HANDLE)
				throw errorEx(tr("The provider returned an invalid generated key handle."));
			for (const auto entry : {qMakePair(kt.publicObject, CK_OBJECT_CLASS(CKO_PUBLIC_KEY)),
					qMakePair(kt.privateObject, CK_OBJECT_CLASS(CKO_PRIVATE_KEY))}) {
				pk11_attr_ulong objectClass(CKA_CLASS);
				pk11_attr_ulong objectType(CKA_KEY_TYPE);
				pk11_attr_data objectId(CKA_ID);
				p11.loadAttribute(objectClass, entry.first);
				p11.loadAttribute(objectType, entry.first);
				p11.loadAttribute(objectId, entry.first);
				if (objectClass.getAttribute()->ulValueLen != sizeof(CK_OBJECT_CLASS) ||
					objectClass.getValue() != entry.second ||
					objectType.getAttribute()->ulValueLen != sizeof(CK_KEY_TYPE) ||
					objectType.getValue() != CKK_RSA ||
					objectId.getData() != kt.id.getData())
					throw errorEx(tr("The generated YubiHSM object does not match the requested key."));
			}
			pk11_attr_bool canSign(CKA_SIGN);
			pk11_attr_bool sensitive(CKA_SENSITIVE);
			pk11_attr_bool extractable(CKA_EXTRACTABLE);
			p11.loadAttribute(canSign, kt.privateObject);
			p11.loadAttribute(sensitive, kt.privateObject);
			p11.loadAttribute(extractable, kt.privateObject);
			if (canSign.getAttribute()->ulValueLen != sizeof(CK_BBOOL) ||
				sensitive.getAttribute()->ulValueLen != sizeof(CK_BBOOL) ||
				extractable.getAttribute()->ulValueLen != sizeof(CK_BBOOL) ||
				!canSign.getValue() ||
				!sensitive.getValue() || extractable.getValue())
				throw errorEx(tr("The generated YubiHSM key has unexpected usage attributes."));
			QSharedPointer<EVP_PKEY> publicKey(load_pubkey(p11, kt.publicObject, CKK_RSA), EVP_PKEY_free);
			QSharedPointer<EVP_PKEY> privateView(load_pubkey(p11, kt.privateObject, CKK_RSA), EVP_PKEY_free);
			if (!publicKey || !privateView ||
				EVP_PKEY_eq(publicKey.data(), privateView.data()) != 1)
				throw errorEx(tr("The generated YubiHSM key views do not match."));
			load_token(p11, kt.publicObject);
			return;
		} catch (const errorEx &err) {
			throw errorEx(tr("YubiHSM may contain a newly generated key. Inspect the token before retrying. %1")
				.arg(err.getString()));
		}
	}

	atts << pk11_attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY) << kt.id;
	QList<CK_OBJECT_HANDLE> objects = p11.objectList(atts);
	if (objects.count() != 1)
		qCritical() << "OBJECTS found:" << objects.count();

	if (objects.count() == 0)
		throw errorEx(tr("Unable to find generated key on card"));

	load_token(p11, objects[0]);
}

pki_scard::~pki_scard()
{
}

QString pki_scard::getTypeString(void) const
{
	return tr("Token %1").arg(pki_key::getTypeString());
}

CK_OBJECT_HANDLE pki_scard::findHsmKey(pkcs11 &p11, const pk11_attr_data &id,
				CK_OBJECT_CLASS cls, CK_KEY_TYPE type) const
{
	// YubiHSM exposes public parameters on both views of the key, but
	// does not support using those parameters as search filters.
	const bool priv = cls == CKO_PRIVATE_KEY;
	pk11_attlist attrs(pk11_attr_ulong(CKA_CLASS, cls));
	if (priv)
		attrs << pk11_attr_ulong(CKA_KEY_TYPE, type);
	attrs << id;
	const auto objects = p11.objectList(attrs);
	if (objects.isEmpty())
		throw errorEx(priv ? tr("The private key was not found on the YubiHSM.")
				   : tr("The public key was not found on the YubiHSM."));
	if (objects.size() != 1)
		throw errorEx(priv ? tr("More than one YubiHSM private key has the requested ID.")
				   : tr("More than one YubiHSM public key has the requested ID."));

	// Metadata matching can precede view selection. Verify the actual
	// object, including leading and embedded zero bytes in its ID.
	const CK_OBJECT_HANDLE object = objects.first();
	if (object == CK_INVALID_HANDLE)
		throw errorEx(tr("The YubiHSM returned an invalid object handle."));
	pk11_attr_ulong actualClass(CKA_CLASS);
	p11.loadAttribute(actualClass, object);
	if (actualClass.getAttribute()->ulValueLen != sizeof(CK_OBJECT_CLASS) ||
		actualClass.getValue() != cls ||
		attribute2bytearray(p11, object, CKA_ID) != id.getData())
		throw errorEx(tr("The YubiHSM returned an unexpected key object."));

	QSharedPointer<EVP_PKEY> actual(load_pubkey(p11, object, type), EVP_PKEY_free);
	if (!actual || EVP_PKEY_eq(key, actual.data()) != 1)
		throw errorEx(tr("The YubiHSM key does not match the stored public key."));
	return object;
}

EVP_PKEY *pki_scard::decryptKey() const
{
	auto p11 = std::make_unique<pkcs11>();
	CK_OBJECT_HANDLE privateKey;
	if (pkcs11::isYubiHsm(card_manufacturer, card_model)) {
		CK_KEY_TYPE type;
		switch (EVP_PKEY_type(getKeyType())) {
		case EVP_PKEY_RSA:
			type = CKK_RSA;
			break;
#ifndef OPENSSL_NO_EC
		case EVP_PKEY_EC:
			type = CKK_EC;
			break;
#endif
		default:
			throw errorEx(tr("Unsupported YubiHSM signing key type."));
		}
		// QByteArray::fromHex also accepts odd lengths and ignores non-hex
		// characters. YubiHSM metadata holds at most 256 bytes per ID.
		constexpr int maxIdBytes = 256;
		if (object_id.size() > 2 * maxIdBytes)
			throw errorEx(tr("Invalid stored YubiHSM key ID."));
		const auto id = getIdAttr();
		const QByteArray raw = id.getData();
		if (raw.isEmpty() || raw.toHex() != object_id.toLatin1().toLower())
			throw errorEx(tr("Invalid stored YubiHSM key ID."));
		p11->startYubiHsmSession(card_serial.trimmed());
		findHsmKey(*p11, id, CKO_PUBLIC_KEY, type);
		privateKey = findHsmKey(*p11, id, CKO_PRIVATE_KEY, type);
	} else {
		slotid slot;
		if (!prepare_card(&slot))
			throw errorEx(tr("Failed to find the key on the token"));
		p11->startSession(slot);
		if (p11->tokenLogin(card_label, false).isNull())
			throw errorEx(tr("Token PIN input cancelled"));

		pk11_attlist atts = objectAttributes(true);
		const auto priv_objects = p11->objectList(atts);
		if (priv_objects.count() != 1)
			throw errorEx(tr("Failed to find the key on the token"));
		privateKey = priv_objects.first();
	}

	std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(
		p11->getPrivateKey(key, privateKey), EVP_PKEY_free);
	if (!pkey)
		throw errorEx(tr("Failed to initialize the key on the token"));
	// The key callbacks own the session after successful setup.
	p11.release();
	pki_openssl_error();
	return pkey.release();
}

void pki_scard::changePin()
{
	slotid slot;

	if (!prepare_card(&slot))
		return;

	pkcs11 p11;
	p11.changePin(slot, false);
}

void pki_scard::changeSoPin()
{
	slotid slot;

	if (!prepare_card(&slot))
		return;

	pkcs11 p11;
	p11.changePin(slot, true);
}

void pki_scard::initPin()
{
	slotid slot;

	if (!prepare_card(&slot))
		return;

	pkcs11 p11;
	p11.initPin(slot);
}

bool pki_scard::isToken()
{
	return true;
}

QVariant pki_scard::getIcon(const dbheader *hd) const
{
	return hd->id == HD_internal_name ?
		QVariant(QPixmap(":scardIco")) : QVariant();
}

bool pki_scard::visible() const
{
	QStringList sl;
	if (pki_base::visible())
		return true;

	sl << card_serial << card_manufacturer << card_model <<
		card_label << slot_label << object_id;
	foreach(QString s, sl) {
		if (s.contains(limitPattern))
			return true;
	}
	return false;
}

void pki_scard::updateLabel(QString label)
{
	XSqlQuery q;
	Transaction;

	if (slot_label == label)
		return;
	if (!TransBegin())
		return;
	slot_label = label;

	SQL_PREPARE(q, "UPDATE tokens SET slot_label=? WHERE item=?");
	q.bindValue(0, slot_label);
	q.bindValue(1, sqlItemId);
	q.exec();
	AffectedItems(sqlItemId);
	TransCommit();
}
