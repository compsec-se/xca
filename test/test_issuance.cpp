/* Certificate issuance and request bookkeeping must succeed together. */
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLoggingCategory>
#include <QProcess>
#include <QSqlQuery>
#include <QTemporaryDir>
#include <QTest>

#include "lib/XcaWarningCore.h"
#include "lib/db_crl.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/db_x509req.h"
#include "lib/oid.h"
#include "lib/pki_evp.h"
#include "lib/pki_crl.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "widgets/MainWindow.h"
#include "widgets/NewX509.h"
#include "ui_MainWindow.h"
#include "ui_NewX509.h"
#include "PwDialogMock.h"

char segv_data[1024];

namespace {
const QByteArray password("temporary-issuance-test");
const QString original("Keep this request note");

class Notices : public xcaWarningCore
{
public:
	int created{}, errors{};
	void information(const QString &) override { ++created; }
	void error(const QString &) override { ++errors; }
};

struct Result {
	bool success{}, notice{}, diagnostic{};
	bool file{};
	QByteArray out, pem;
};

struct State {
	bool done{};
	QString comment;
	int certificates{};
	QByteArray der;
};
}

class test_issuance : public QObject
{
	Q_OBJECT
	QTemporaryDir root;
	Notices *notices{};
	QString fixture;
	QByteArray csr;

	void open(const QString &path)
	{
		PwDialogCore::cmdline_passwd = password;
		Database.open(path);
		QVERIFY(Database.isOpen());
		QCOMPARE(QSqlDatabase::database().driverName(), QString("QSQLITE"));
		QVERIFY(!pkcs11::libraries.loaded());
	}

	// All writes, including the triggers, are confined to a fresh fixture copy.
	void inject(const QString &fault, const QString &id)
	{
		if (fault.isEmpty())
			return;
		QSqlQuery q;
		if (fault == "commit") {
			// Deferred constraints allow both UPDATEs to finish before COMMIT fails.
			QVERIFY(q.exec("PRAGMA foreign_keys = ON"));
			QVERIFY(q.exec("PRAGMA foreign_keys") && q.next() && q.value(0).toBool());
			QVERIFY(q.exec("CREATE TABLE parent (id INTEGER PRIMARY KEY)"));
			QVERIFY(q.exec("CREATE TABLE child (id INTEGER REFERENCES parent(id) "
					"DEFERRABLE INITIALLY DEFERRED)"));
			QVERIFY(q.exec("CREATE TRIGGER reject_commit AFTER UPDATE OF signed ON requests "
					"BEGIN INSERT INTO child VALUES (1); END"));
			return;
		}
		QString event;
		if (fault == "insert")
			event = "INSERT ON certs";
		else if (fault.startsWith("flag"))
			event = "UPDATE OF signed ON requests WHEN OLD.item=" + id;
		else
			event = "UPDATE OF comment ON items WHEN OLD.id=" + id;
		const QString action = fault.endsWith("ignored") ? "IGNORE" :
			"ABORT, 'Synthetic issuance failure'";
		QVERIFY2(q.exec("CREATE TRIGGER reject_write BEFORE " + event +
				" BEGIN SELECT RAISE(" + action + "); END"), qPrintable(q.lastError().text()));
	}

	void snapshot(State &state)
	{
		const auto requests = Store.getAll<pki_x509req>();
		QCOMPARE(requests.size(), 1);
		auto *request = requests.first();
		QVERIFY(request->i2d() == csr);
		state.done = request->getDone();
		state.comment = request->getComment();
		auto *model = Database.model<db_x509>();
		auto *issuer = dynamic_cast<pki_x509 *>(model->getByName("Issuer"));
		QVERIFY(issuer);
		for (auto *cert : Store.getAll<pki_x509>()) {
			if (cert == issuer)
				continue;
			++state.certificates;
			QVERIFY(model->index(cert).isValid());
			QCOMPARE(X509_verify(cert->getCert(), X509_get0_pubkey(issuer->getCert())), 1);
			QCOMPARE(EVP_PKEY_eq(X509_get0_pubkey(cert->getCert()),
						X509_REQ_get0_pubkey(request->getReq())), 1);
			state.der = cert->i2d();
		}
	}

	void runCli(const QString &mode, const QString &path, Result &result)
	{
		const QDir dir = QFileInfo(path).dir();
		auto env = QProcessEnvironment::systemEnvironment();
		for (auto name : {"XCA_ARGUMENTS", "XCA_DEBUG", "XCA_ABORT_ON_WARNING", "DESTDIR"})
			env.remove(name);
		for (auto name : {"HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME"})
			env.insert(name, dir.path());
		env.insert("XCA_PORTABLE", "1");
		env.insert("XCA_TEST_DB", password);
		QStringList args{"--no-gui", "--database=" + path, "--password=env:XCA_TEST_DB",
			"--sign-req=Request", "--signer=Issuer"};
		if (mode == "stdout")
			args << "--pem";
		if (mode == "file")
			args << "--pem-file=out.pem";
		QProcess proc;
		proc.setProcessEnvironment(env);
		proc.setWorkingDirectory(dir.path());
		proc.setStandardInputFile(QProcess::nullDevice());
		proc.start(XCA_PROGRAM, args);
		QVERIFY2(proc.waitForStarted(5000), qPrintable(proc.errorString()));
		if (!proc.waitForFinished(10000)) {
			proc.kill();
			proc.waitForFinished(3000);
			QFAIL("Signing timed out");
		}
		QCOMPARE(proc.exitStatus(), QProcess::NormalExit);
		result.success = proc.exitCode() == 0;
		result.out = proc.readAllStandardOutput();
		const QByteArray err = proc.readAllStandardError();
		QVERIFY(!result.out.contains(password) && !err.contains(password));
		QVERIFY(!err.contains("-----BEGIN "));
		result.notice = result.out.contains("Information") || err.contains("Information");
		result.diagnostic = err.contains("Error:") || err.contains("error occurred");
		QFile file(dir.filePath("out.pem"));
		result.file = file.exists();
		if (result.file) {
			QVERIFY(file.open(QIODevice::ReadOnly));
			result.pem = file.readAll();
		} else if (mode == "stdout")
			result.pem = result.out;
	}

	void runModel(bool dialog, pki_x509req *request, Result &result)
	{
		auto *model = Database.model<db_x509>();
		auto *issuer = dynamic_cast<pki_x509 *>(model->getByName("Issuer"));
		QVERIFY(issuer && issuer->canSign());
		notices->created = notices->errors = 0;
		if (dialog) {
			NewX509 wizard;
			wizard.setCert();
			wizard.defineRequest(request);
			wizard.defineSigner(issuer, false);
			QCOMPARE(wizard.getSelectedReq(), request);
			QCOMPARE(wizard.getSelectedSigner(), issuer);
			result.success = model->newCert(&wizard) != nullptr;
		} else {
			result.success = model->newCert(signjob(request, issuer), QString()) != nullptr;
		}
		result.notice = notices->created > 0;
		result.diagnostic = notices->errors > 0;
	}

private slots:
	void initTestCase()
	{
		QVERIFY(root.isValid());
		QLoggingCategory::setFilterRules("*.debug=false");
		Settings.clear();
		initOIDs();
		mainwin = new MainWindow;
		PwDialogCore::setGui(new PwDialogMock);
		notices = new Notices;
		xcaWarning::setGui(notices);

		fixture = root.filePath("fixture.xdb");
		open(fixture);
		if (QTest::currentTestFailed())
			return;
		Settings["pkcs11path"] = QString();
		Settings["suppress_messages"] = false;
		auto *key = new pki_evp("Local key");
		key->generate(keyjob("RSA:2048"));
		QVERIFY(Database.insert(key));
		auto *issuer = new pki_x509("Issuer");
		x509name subject;
		subject.addEntryByNid(NID_commonName, "Issuance test CA");
		issuer->setSubject(subject);
		issuer->setIssuer(subject);
		issuer->setSerial(a1int(1L));
		issuer->setNotBefore(a1time::now());
		issuer->setNotAfter(a1time::now().addDays(365));
		issuer->setPubKey(key);
		X509V3_CTX context{};
		X509V3_set_ctx(&context, issuer->getCert(), issuer->getCert(), nullptr, nullptr, 0);
		x509v3ext ext;
		ext.create(NID_basic_constraints, "critical,CA:TRUE", &context);
		ext.create(NID_subject_key_identifier, "hash", &context);
		issuer->sign(key, digest::getDefault());
		QVERIFY(Database.insert(issuer));
		QVERIFY(issuer->canSign());

		pki_evp client("Client");
		client.generate(keyjob("RSA:2048"));
		x509name name;
		name.addEntryByNid(NID_commonName, "issuance.xca.test");
		auto *request = new pki_x509req("Request");
		request->createReq(&client, name, digest::getDefault(), {});
		QVERIFY(request->verify());
		request->setComment(original);
		csr = request->i2d();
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
		delete mainwin;
		mainwin = nullptr;
		pki_export::free_elements();
	}

	void issue_data()
	{
		QTest::addColumn<QString>("mode");
		QTest::addColumn<QString>("fault");
		QTest::addColumn<bool>("marked");
		for (QString path : {"plain", "stdout", "file", "model", "dialog"}) {
			auto row = [path](QString problem, bool prior = false) {
				const QString name = path + (prior ? "-marked-" : "-") +
					(problem.isEmpty() ? "success" : problem);
				QTest::newRow(qPrintable(name)) << path << problem << prior;
			};
			row({});
			row({}, true);
			row("insert");
			row("flag");
			row("comment");
			row("comment", true);
			row("flag-ignored");
			row("comment-ignored");
			// PRAGMA foreign_keys is connection-local.
			if (path == "model" || path == "dialog")
				row("commit");
		}
	}

	void issue()
	{
		QFETCH(QString, mode);
		QFETCH(QString, fault);
		QFETCH(bool, marked);
		// Keep the directory alive until cleanup() has closed the database,
		// including when an assertion fails on Windows.
		const QString folder = root.filePath(QTest::currentDataTag());
		QVERIFY(QDir().mkdir(folder));
		const QString path = QDir(folder).filePath("issuance.xdb");
		QVERIFY(QFile::copy(fixture, path));
		open(path);
		if (QTest::currentTestFailed())
			return;
		const auto requests = Store.getAll<pki_x509req>();
		QCOMPARE(requests.size(), 1);
		auto *request = requests.first();
		if (marked)
			request->markSigned(true);
		QCOMPARE(request->getDone(), marked);
		QCOMPARE(request->getComment(), original);
		inject(fault, request->getSqlItemId().toString());
		if (QTest::currentTestFailed())
			return;

		const bool local = mode == "model" || mode == "dialog";
		const bool success = fault.isEmpty();
		Result result;
		State live, saved;
		QStringList problems;
		if (local) {
			runModel(mode == "dialog", request, result);
			if (QTest::currentTestFailed())
				return;
			snapshot(live);
			// A failed SQLite commit leaves the transaction open until rollback.
			if (!QSqlDatabase::database().transaction())
				problems << "connection still in transaction";
			QVERIFY(QSqlDatabase::database().rollback());
			Database.close();
		} else {
			Database.close();
			runCli(mode, path, result);
		}
		if (QTest::currentTestFailed())
			return;

		open(path);
		if (QTest::currentTestFailed())
			return;
		snapshot(saved);
		QSqlQuery counts;
		QVERIFY(counts.exec("SELECT (SELECT count(*) FROM items), "
				"(SELECT count(*) FROM x509super), (SELECT count(*) FROM certs)"));
		QVERIFY(counts.next());
		if (counts.value(0).toInt() != 3 + int(success) ||
		    counts.value(1).toInt() != 2 + int(success) ||
		    counts.value(2).toInt() != 1 + int(success))
			problems << "unexpected database rows";
		counts.finish();

		if (result.success != success)
			problems << "wrong result";
		if (result.notice != success || result.diagnostic != !success)
			problems << "wrong notification";
		if (saved.certificates != int(success) || saved.done != (success || marked))
			problems << "wrong certificate count or request flag";
		const bool appended = saved.comment.startsWith(original + "\n") &&
			saved.comment.count("Issuer") == 1;
		if (success ? !appended : saved.comment != original)
			problems << "wrong request history";
		if (local && (live.done != saved.done || live.comment != saved.comment ||
				live.certificates != saved.certificates || live.der != saved.der))
			problems << "model and reopened database disagree";
		if (result.file != (success && mode == "file") || (!success && !result.out.isEmpty()))
			problems << "unexpected output";
		if (success && (mode == "file" || mode == "stdout")) {
			QSharedPointer<BIO> bio(BIO_new_mem_buf(result.pem.constData(),
						result.pem.size()), BIO_free);
			QVERIFY(bio);
			QSharedPointer<X509> cert(PEM_read_bio_X509(bio.data(), nullptr, nullptr,
					nullptr), X509_free);
			QVERIFY(cert);
			QByteArray der(i2d_X509(cert.data(), nullptr), '\0');
			auto *bytes = reinterpret_cast<unsigned char *>(der.data());
			QVERIFY(i2d_X509(cert.data(), &bytes) > 0);
			QVERIFY(der == saved.der);
		}
		qInfo("success=%d notice=%d error=%d file=%d pem=%d liveCerts=%d liveDone=%d "
			"liveNote=%d savedCerts=%d savedDone=%d savedNote=%d",
			result.success, result.notice, result.diagnostic, result.file,
			result.pem.contains("-----BEGIN CERTIFICATE-----"),
			local ? live.certificates : -1, local ? int(live.done) : -1,
			local ? int(live.comment != original) : -1, saved.certificates,
			saved.done, saved.comment != original);
		QVERIFY2(problems.isEmpty(), qPrintable(problems.join(", ")));
	}

	void withoutRequest_data()
	{
		QTest::addColumn<bool>("failInsert");
		QTest::newRow("success") << false;
		QTest::newRow("insert-failure-and-retry") << true;
	}

	void withoutRequest()
	{
		QFETCH(bool, failInsert);
		const QString folder = root.filePath("without-request-" +
			QString::fromLatin1(QTest::currentDataTag()));
		QVERIFY(QDir().mkdir(folder));
		const QString path = QDir(folder).filePath("issuance.xdb");
		QVERIFY(QFile::copy(fixture, path));
		open(path);
		if (QTest::currentTestFailed())
			return;

		auto *certs = Database.model<db_x509>();
		auto *key = dynamic_cast<pki_key *>(
			Database.model<db_key>()->getByName("Local key"));
		auto *request = Store.getAll<pki_x509req>().first();
		QVERIFY(certs && key && request);
		QCOMPARE(request->getDone(), false);
		QCOMPARE(request->getComment(), original);
		QCOMPARE(request->i2d(), csr);

		QSqlQuery q;
		if (failInsert)
			inject("insert", QString());
		if (QTest::currentTestFailed())
			return;

		bool selected = false;
		auto issueSelfSigned = [&]() {
			NewX509 wizard;
			wizard.setCert();
			wizard.fromReqCB->setChecked(false);
			wizard.usedKeysToo->setChecked(true);
			wizard.keyList->setCurrentPkiItem(key);
			wizard.selfSignRB->setChecked(true);
			wizard.description->setText("Local self signed");
			x509name subject;
			subject.addEntryByNid(NID_commonName, "local-self.xca.test");
			wizard.setX509name(subject);
			selected = !wizard.fromReqCB->isChecked() &&
				wizard.selfSignRB->isChecked() &&
				wizard.getSelectedKey() == key;
			return certs->newCert(&wizard);
		};

		notices->created = notices->errors = 0;
		auto *issued = issueSelfSigned();
		QVERIFY(selected);
		QCOMPARE(issued != nullptr, !failInsert);
		QCOMPARE(notices->created > 0, !failInsert);
		QCOMPARE(notices->errors > 0, failInsert);
		QCOMPARE(Store.getAll<pki_x509>().size(), failInsert ? 1 : 2);
		QCOMPARE(request->getDone(), false);
		QCOMPARE(request->getComment(), original);
		QCOMPARE(request->i2d(), csr);
		if (failInsert) {
			QVERIFY(certs->getByName("Local self signed") == nullptr);
			QVERIFY(QSqlDatabase::database().transaction());
			QVERIFY(QSqlDatabase::database().rollback());
			QVERIFY(q.exec("DROP TRIGGER reject_write"));
			q.finish();
			notices->created = notices->errors = 0;
			issued = issueSelfSigned();
			QVERIFY(selected && issued);
			QCOMPARE(notices->created, 1);
			QCOMPARE(notices->errors, 0);
		}
		QVERIFY(issued);
		QCOMPARE(issued->getSigner(), issued);
		QCOMPARE(X509_verify(issued->getCert(),
				X509_get0_pubkey(issued->getCert())), 1);
		QCOMPARE(Store.getAll<pki_x509>().size(), 2);
		QVERIFY(q.exec("SELECT count(*) FROM certs"));
		QVERIFY(q.first());
		QCOMPARE(q.value(0).toInt(), 2);
		q.finish();
		q = QSqlQuery();
		Database.close();

		open(path);
		certs = Database.model<db_x509>();
		issued = dynamic_cast<pki_x509 *>(certs->getByName("Local self signed"));
		request = Store.getAll<pki_x509req>().first();
		QVERIFY(issued && request);
		QCOMPARE(issued->getSigner(), issued);
		QCOMPARE(X509_verify(issued->getCert(),
				X509_get0_pubkey(issued->getCert())), 1);
		QCOMPARE(request->getDone(), false);
		QCOMPARE(request->getComment(), original);
		QCOMPARE(request->i2d(), csr);
	}

	void issuerLinks_data()
	{
		QTest::addColumn<QString>("fault");
		for (const char *name : {"success", "child", "crl", "child-ignored",
				"crl-ignored", "commit", "insert-items", "insert-x509super",
				"insert-certs", "insert-authority"})
			QTest::newRow(name) << QString::fromLatin1(name);
	}

	void issuerLinks()
	{
		QFETCH(QString, fault);
		const QString folder = root.filePath("links-" + fault);
		QVERIFY(QDir().mkdir(folder));
		const QString path = QDir(folder).filePath("links.xdb");
		QVERIFY(QFile::copy(fixture, path));
		open(path);
		auto *certs = Database.model<db_x509>();
		auto *crls = Database.model<db_crl>();
		auto *issuer = dynamic_cast<pki_x509 *>(certs->getByName("Issuer"));
		auto *client = Store.getAll<pki_x509req>().first();
		QVERIFY(issuer && crls && client);

		auto *child = new pki_x509("Previous child");
		QScopedPointer<pki_key> clientKey(client->getPubKey());
		QVERIFY(clientKey);
		child->setSubject(client->getSubject());
		child->setIssuer(issuer->getSubject());
		child->setPubKey(clientKey.data());
		child->setSerial(a1int(2L));
		child->setNotBefore(a1time::now());
		child->setNotAfter(a1time::now().addDays(30));
		child->sign(issuer->getRefKey(), digest::getDefault());
		QVERIFY(Database.insert(child));
		QCOMPARE(child->getSigner(), issuer);
		const QVariant childId = child->getSqlItemId();
		x509rev revoked;
		revoked.setSerial(child->getSerial());
		revoked.setDate(a1time::now());
		QVERIFY(revoked.isValid());
		child->setRevoked(revoked);
		x509revList oldRevocations(revoked);
		issuer->mergeRevList(oldRevocations);
		QCOMPARE(issuer->getRevList().size(), 1);

		auto *list = crls->newCrl(crljob(issuer), "Previous CRL", false);
		QVERIFY(list);
		QCOMPARE(list->getIssuer(), issuer);
		const QVariant listId = list->getSqlItemId();

		extList extensions;
		extensions << x509v3ext(NID_basic_constraints, "critical,CA:TRUE", nullptr);
		auto *request = new pki_x509req("Renew CA");
		request->createReq(issuer->getRefKey(), issuer->getSubject(),
				digest::getDefault(), extensions);
		QVERIFY(request->verify());
		request->setComment(original);
		QVERIFY(Database.insert(request));
		QCOMPARE(request->issuedCerts(), 1);
		const QVariant requestId = request->getSqlItemId();

		QSqlQuery q;
		if (fault == "commit") {
			inject("commit", requestId.toString());
		} else if (fault != "success") {
			const bool insertion = fault.startsWith("insert-");
			const QString table = insertion ? fault.mid(7) :
				(fault.startsWith("child") ? "certs" : "crls");
			const QVariant target = table == "certs" ? childId : listId;
			const QString event = insertion ? "INSERT" : "UPDATE OF issuer";
			const QString condition = insertion ? QString() :
				" WHEN OLD.item=" + target.toString();
			const QString action = insertion || fault.endsWith("ignored") ?
				"IGNORE" : "ABORT, 'Synthetic issuer link failure'";
			QVERIFY2(q.exec("CREATE TRIGGER reject_link BEFORE " + event + " ON " +
					table + condition +
					" BEGIN SELECT RAISE(" + action + "); END"),
				qPrintable(q.lastError().text()));
		}

		signjob job(request, issuer);
		job.copyReqExt = true;
		job.notAfterDays = 400;
		notices->created = notices->errors = 0;
		auto *issued = certs->newCert(job, "Renewed CA", false);
		const bool success = fault == "success";
		QCOMPARE(issued != nullptr, success);
		QCOMPARE(notices->created, 0);
		QCOMPARE(notices->errors > 0, !success);
		QCOMPARE(request->getDone(), success);
		QCOMPARE(request->getComment() == original, !success);
		QCOMPARE(request->issuedCerts(), success ? 2 : 1);
		QCOMPARE(Store.getAll<pki_x509>().size(), success ? 3 : 2);
		QCOMPARE(child->getSigner(), success ? issued : issuer);
		QCOMPARE(list->getIssuer(), success ? issued : issuer);
		QVERIFY(child->isRevoked());
		if (success) {
			QVERIFY(issued->isCA());
			QCOMPARE(issued->getSigner(), issuer);
			QCOMPARE(issued->getRevList().size(), 1);
		}

		QVERIFY(q.exec("SELECT issuer FROM certs WHERE item=" + childId.toString()));
		QVERIFY(q.first());
		QCOMPARE(q.value(0), success ? issued->getSqlItemId() : issuer->getSqlItemId());
		q.finish();
		QVERIFY(q.exec("SELECT issuer FROM crls WHERE item=" + listId.toString()));
		QVERIFY(q.first());
		QCOMPARE(q.value(0), success ? issued->getSqlItemId() : issuer->getSqlItemId());
		q.finish();
		QVERIFY(QSqlDatabase::database().transaction());
		QVERIFY(QSqlDatabase::database().rollback());
		q = QSqlQuery();
		Database.close();

		open(path);
		certs = Database.model<db_x509>();
		issuer = dynamic_cast<pki_x509 *>(certs->getByName("Issuer"));
		child = dynamic_cast<pki_x509 *>(certs->getByName("Previous child"));
		issued = dynamic_cast<pki_x509 *>(certs->getByName("Renewed CA"));
		list = Store.getAll<pki_crl>().first();
		request = dynamic_cast<pki_x509req *>(
			Database.model<db_x509req>()->getByName("Renew CA"));
		QVERIFY(issuer && child && list && request);
		QCOMPARE(issued != nullptr, success);
		QCOMPARE(child->getSigner(), success ? issued : issuer);
		QCOMPARE(list->getIssuer(), success ? issued : issuer);
		QVERIFY(child->isRevoked());
		QCOMPARE(request->getDone(), success);
		QCOMPARE(request->getComment() == original, !success);
		if (success)
			QCOMPARE(issued->getRevList().size(), 1);

		if (!success) {
			QSqlQuery drop;
			QVERIFY(drop.exec("DROP TRIGGER " +
					QString(fault == "commit" ? "reject_commit" : "reject_link")));
			drop.finish();
			notices->created = notices->errors = 0;
			job = signjob(request, issuer);
			job.copyReqExt = true;
			job.notAfterDays = 400;
			issued = certs->newCert(job, "Renewed CA", false);
			QVERIFY(issued && issued->isCA());
			QCOMPARE(notices->errors, 0);
			QCOMPARE(child->getSigner(), issued);
			QCOMPARE(list->getIssuer(), issued);
			QVERIFY(child->isRevoked());
			QCOMPARE(issued->getRevList().size(), 1);
			QCOMPARE(request->issuedCerts(), 2);
		}
	}

	void latestRequestComment()
	{
		const QString folder = root.filePath("latest-comment");
		QVERIFY(QDir().mkdir(folder));
		const QString path = QDir(folder).filePath("issuance.xdb");
		QVERIFY(QFile::copy(fixture, path));
		open(path);
		auto *request = Store.getAll<pki_x509req>().first();
		auto *issuer = dynamic_cast<pki_x509 *>(
			Database.model<db_x509>()->getByName("Issuer"));
		QVERIFY(request && issuer);
		QCOMPARE(request->getComment(), original);
		{
			QSqlQuery q;
			QVERIFY(q.exec("UPDATE items SET comment='Newer note' WHERE id=" +
					request->getSqlItemId().toString()));
			QCOMPARE(q.numRowsAffected(), 1);
		}
		auto *issued = Database.model<db_x509>()->newCert(
				signjob(request, issuer), QString(), false);
		QVERIFY(issued);
		QVERIFY(request->getComment().startsWith("Newer note\n"));
		QVERIFY(!request->getComment().contains(original));
		Database.close();
		open(path);
		request = Store.getAll<pki_x509req>().first();
		QVERIFY(request->getDone());
		QVERIFY(request->getComment().startsWith("Newer note\n"));
		QVERIFY(!request->getComment().contains(original));
	}
};

QTEST_MAIN(test_issuance)
#include "test_issuance.moc"
