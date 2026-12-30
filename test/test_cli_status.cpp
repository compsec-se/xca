/* Verify console results as observed by callers, including persisted state. */
#include <QFile>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QLoggingCategory>
#include <QProcess>
#include <QSqlQuery>
#include <QTemporaryDir>
#include <QTest>
#include <cstdlib>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include "lib/PwDialogCore.h"
#include "lib/XcaWarningCore.h"
#include "lib/database_model.h"
#include "lib/db_crl.h"
#include "lib/exception.h"
#include "lib/pki_crl.h"
#include "lib/pki_evp.h"
#include "lib/pki_multi.h"
#include "lib/pki_scard.h"
#include "lib/pki_x509req.h"

char segv_data[1024];
int read_cmdline(int, char **, bool, pki_multi **);

namespace {
const QByteArray marker("disposable-database");

// The production CLI has no option for supplying a token PIN. Only the two
// scripted prompt cases run the dispatcher with this handler installed.
class ScriptedPin : public PwDialogUI_i
{
	open_result execute(pass_info *info, Passwd *out, bool write, bool) override
	{
		pass_info pin({}, {});
		pin.setPin();
		const auto module = qEnvironmentVariable("XCA_TEST_MODULE");
		if (write || info->getType() != pin.getType() || module.isEmpty() ||
				pkcs11::libraries.rowCount() != 1 ||
				pkcs11::libraries.getPkcs11Provider() != "1:" + module)
			std::exit(90);
		QFile trace("mock.trace");
		if (!trace.open(QIODevice::WriteOnly | QIODevice::Append))
			std::exit(91);
		trace.write("prompt\n");
		if (qgetenv("XCA_TEST_SCENARIO") == "cancel")
			return pw_cancel;
		*out = "synthetic-pin";
		return pw_ok;
	}
};

QByteArray contents(const QString &name)
{
	QFile file(name);
	return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

enum Outcome { Failure, Query, Certificate, RevocationList, ExportFailure, CrlGuard };
}

class test_cli_status : public QObject
{
	Q_OBJECT
	QTemporaryDir root;
	QByteArray modulus;
	QString module;
	QString issuerId;
	static constexpr long initialNumber = 7;

	QString fixture(bool token) const
	{
		return root.filePath(token ? "token.xdb" : "software.xdb");
	}

	void createFixture(bool token)
	{
		PwDialogCore::cmdline_passwd = marker;
		Database.open(fixture(token));
		QVERIFY(Database.isOpen());
		Settings["pkcs11path"] = token ? module : QString();
		Settings["suppress_messages"] = false;

		QScopedPointer<pki_evp> software(new pki_evp("Local key"));
		software->generate(keyjob("RSA:2048"));
		QSharedPointer<EVP_PKEY> key(software->decryptKey(), EVP_PKEY_free);
		QSharedPointer<EVP_PKEY> clientKey(EVP_PKEY_Q_keygen(nullptr, nullptr,
					"RSA", size_t(2048)), EVP_PKEY_free);
		QVERIFY(key && clientKey);
		pki_key *reference = nullptr;
		if (token) {
			BIGNUM *bn = nullptr;
			QVERIFY(EVP_PKEY_get_bn_param(key.data(), OSSL_PKEY_PARAM_RSA_N, &bn));
			modulus = pk11_attr_data(CKA_MODULUS, bn).getData().toHex();
			qputenv("XCA_TEST_MODULUS", modulus);
			pkcs11_lib driver(module);
			QVERIFY(driver.isLoaded());
			pkcs11 session;
			session.startSession(slotid(&driver, 1));
			auto *card = new pki_scard("Mock key");
			card->load_token(session, 1);
			qunsetenv("XCA_TEST_MODULUS");
			reference = card;
		} else
			reference = software.take();
		QVERIFY(Database.insert(reference));

		auto *issuer = new pki_x509("Issuer");
		x509name subject;
		subject.addEntryByNid(NID_commonName, "Mock issuer");
		issuer->setSubject(subject);
		issuer->setIssuer(subject);
		issuer->setSerial(a1int(1L));
		issuer->setNotBefore(a1time::now());
		issuer->setNotAfter(a1time::now().addDays(30));
		issuer->setPubKey(reference);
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
		QVERIFY(issuer->getRefKey() == reference);
		if (!token)
			issuerId = issuer->getSqlItemId().toString();
		// Exercise the CRL number increment and detect persistence after errors.
		{
			QSqlQuery seed;
			QVERIFY(seed.exec("UPDATE authority SET crlNo=7"));
			QCOMPARE(seed.numRowsAffected(), 1);
		}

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

private slots:
	void initTestCase()
	{
		QLoggingCategory::setFilterRules("*.debug=false");
		Settings.clear();
		qunsetenv("XCA_TEST_SCENARIO");
		xcaWarning::setGui(new xcaWarningCore);
		QVERIFY(root.isValid());
		module = root.filePath(QFileInfo(CLI_MODULE).fileName());
		QVERIFY(QFile::copy(CLI_MODULE, module));
		createFixture(false);
		createFixture(true);
	}

	void cleanup()
	{
		Database.close();
		PwDialogCore::cmdline_passwd.cleanse();
		qunsetenv("XCA_TEST_SCENARIO");
		qunsetenv("XCA_TEST_MODULUS");
	}

	void cleanupTestCase()
	{
		cleanup();
		xcaWarning::setGui(nullptr);
	}

	void status_data()
	{
		QTest::addColumn<QStringList>("options");
		QTest::addColumn<QByteArray>("scenario");
		QTest::addColumn<int>("outcome");
		auto row = [](const char *name, QStringList args, Outcome expected = Failure,
				QByteArray mode = {}) {
			QTest::newRow(name) << args << mode << int(expected);
		};
		row("version", {"--version"}, Query);
		row("help", {"--help"}, Query);
		row("list", {"--list-items"}, Query);
		row("unknown-option", {"--invalid-c3-option"});
		row("missing-value", {"--days"});
		row("bad-database", {"--list-items"});
		row("bad-key-type", {"--keygen=invalid-key-type"});
		row("missing-request", {"--sign-req=absent", "--signer=Issuer"});
		row("missing-signer", {"--sign-req=Request", "--signer=absent"});
		row("missing-issuer", {"--crlgen=absent"});
		row("missing-revoke", {"--revoke=absent"});
		row("missing-unrevoke", {"--unrevoke=absent"});
		row("missing-selection", {"--select=999999", "--pem"});
		row("bad-days", {"--sign-req=Request", "--signer=Issuer", "--days=0"});
		row("bad-hash", {"--sign-req=Request", "--signer=Issuer", "--hash=no-such-hash"});
		row("export-only", {"--select=" + issuerId, "--pem-file=missing/out.pem"});
		for (bool crl : {false, true}) {
			const QByteArray name = crl ? "crl-" : "issue-";
			const QStringList job = crl ? QStringList{"--crlgen=Issuer"} :
				QStringList{"--sign-req=Request", "--signer=Issuer"};
			const auto product = crl ? RevocationList : Certificate;
			row(name + "file", job + QStringList{"--pem-file=out.pem"}, product);
			row(name + "stdout", job + QStringList{"--pem"}, product);
			row(name + "export-failure", job + QStringList{"--pem-file=missing/out.pem"},
				ExportFailure);
			for (QByteArray mode : {"absent", "no-input", "cancel", "login", "sign"})
				row(name + mode, job + QStringList{"--pem-file=out.pem"}, Failure, mode);
			row(name + "sign-stdout", job + QStringList{"--pem"}, Failure, "sign");
			if (crl) {
				row("crl-sign-guard-file", job + QStringList{"--pem-file=out.pem"},
					CrlGuard, "sign");
				row("crl-sign-guard-stdout", job + QStringList{"--pem"},
					CrlGuard, "sign");
			}
		}
	}

	void status()
	{
		QFETCH(QStringList, options);
		QFETCH(QByteArray, scenario);
		QFETCH(int, outcome);
		QTemporaryDir dir;
		QVERIFY(dir.isValid());
		const bool invalid = QByteArray(QTest::currentDataTag()) == "bad-database";
		const bool helper = scenario == "cancel" || scenario == "login";
		const bool token = !scenario.isEmpty();
		const QString db = dir.filePath("test.xdb");
		if (invalid) {
			QFile file(db);
			QVERIFY(file.open(QIODevice::WriteOnly));
			QVERIFY(file.write("invalid database") > 0);
		} else {
			QVERIFY(QFile::copy(fixture(token), db));
		}

		auto env = QProcessEnvironment::systemEnvironment();
		for (auto name : {"XCA_ARGUMENTS", "XCA_DEBUG", "XCA_ABORT_ON_WARNING", "DESTDIR"})
			env.remove(name);
		for (auto name : {"HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME"})
			env.insert(name, dir.path());
		env.insert("XCA_PORTABLE", "1");
		env.insert("QT_COMMAND_LINE_PARSER_NO_GUI_MESSAGE_BOXES", "1");
		env.insert("XCA_TEST_DB", marker);
		env.insert("XCA_TEST_MODULE", module);
		env.insert("XCA_TEST_MODULUS", modulus);
		env.insert("XCA_TEST_SCENARIO", scenario);
		QStringList args{"--no-gui", "--database=" + db, "--password=env:XCA_TEST_DB"};
		args += options;
		if (helper)
			args.prepend("--scripted-pin");

		QProcess proc;
		proc.setProcessEnvironment(env);
		proc.setWorkingDirectory(dir.path());
		proc.setStandardInputFile(QProcess::nullDevice());
		proc.start(helper ? QCoreApplication::applicationFilePath() : QString(XCA_PROGRAM), args);
		QVERIFY2(proc.waitForStarted(5000), qPrintable(proc.errorString()));
		QElapsedTimer elapsed;
		elapsed.start();
		QByteArray out, err;
		do {
			proc.waitForFinished(100);
			out += proc.readAllStandardOutput();
			err += proc.readAllStandardError();
			if (elapsed.elapsed() > 10000 || out.size() + err.size() > 256 * 1024) {
				proc.kill();
				proc.waitForFinished(3000);
				QFAIL("Child exceeded time or output budget");
			}
		} while (proc.state() != QProcess::NotRunning);
		if (proc.exitStatus() != QProcess::NormalExit)
			qInfo("child exit=%d status=%d error=%d out=%d err=%d",
				proc.exitCode(), int(proc.exitStatus()), int(proc.error()),
				int(out.size()), int(err.size()));
		QCOMPARE(proc.exitStatus(), QProcess::NormalExit);
		QVERIFY(!out.contains(marker) && !err.contains(marker));
		QVERIFY(!out.contains("synthetic-pin") && !err.contains("synthetic-pin"));
		const auto calls = contents(dir.filePath("mock.trace")).split('\n');
		const auto file = contents(dir.filePath("out.pem"));
		const bool outError = out.contains("Error:") || out.contains("error occurred");
		// Startup warnings are independent of the requested operation.
		const bool errError = err.contains("Error:") || err.contains("error occurred") ||
			err.contains("OpenSSL error") ||
			err.contains("Unknown option") || err.contains("Missing value") ||
			err.contains("Critical:");
		const bool crl = options.contains("--crlgen=Issuer");
		const bool stdoutPem = options.contains("--pem");
		const bool success = outcome == Certificate || outcome == RevocationList;
		const bool guard = outcome == CrlGuard;
		const bool failed = outcome == Failure || outcome == ExportFailure || guard;
		const QByteArray pem = stdoutPem ? out : file;
		bool verified = false, done = false, pemVerified = false, same = false;
		int signatureBytes = -1;
		int certs = 0, crls = 0;
		long number = 0;
		QByteArray stored;
		if (!invalid) {
			PwDialogCore::cmdline_passwd = marker;
			Database.open(db);
			QVERIFY(Database.isOpen());
			const auto requests = Store.getAll<pki_x509req>();
			QCOMPARE(requests.size(), 1);
			done = requests.first()->getDone();
			pki_x509 *issuer = nullptr, *issued = nullptr;
			for (auto *cert : Store.getAll<pki_x509>()) {
				if (cert->getIntName() == "Issuer")
					issuer = cert;
				else {
					certs++;
					issued = cert;
				}
			}
			QVERIFY(issuer);
			number = issuer->getCrlNumber().getLong();
			auto *pub = X509_get0_pubkey(issuer->getCert());
			QVERIFY(pub);
			const auto lists = Store.getAll<pki_crl>();
			crls = lists.size();
			if (issued) {
				stored = issued->i2d();
				verified = X509_verify(issued->getCert(), pub) == 1 &&
					EVP_PKEY_eq(X509_get0_pubkey(issued->getCert()),
						X509_REQ_get0_pubkey(requests.first()->getReq())) == 1;
				if (!pem.isEmpty()) {
					QSharedPointer<BIO> input(BIO_new_mem_buf(pem.constData(), pem.size()), BIO_free);
					QSharedPointer<X509> cert(PEM_read_bio_X509(input.data(), nullptr,
								nullptr, nullptr), X509_free);
					pemVerified = cert && X509_verify(cert.data(), pub) == 1;
					same = cert && X509_cmp(cert.data(), issued->getCert()) == 0;
				}
			}
			if (crls) {
				stored = lists.first()->i2d();
				const auto *data = reinterpret_cast<const unsigned char *>(stored.constData());
				QSharedPointer<X509_CRL> list(d2i_X509_CRL(nullptr, &data, stored.size()),
								X509_CRL_free);
				verified = list && X509_CRL_verify(list.data(), pub) == 1;
				if (list) {
					const ASN1_BIT_STRING *sig = nullptr;
					X509_CRL_get0_signature(list.data(), &sig, nullptr);
					signatureBytes = sig ? ASN1_STRING_length(sig) : 0;
				}
				if (!pem.isEmpty()) {
					QSharedPointer<BIO> input(BIO_new_mem_buf(pem.constData(), pem.size()), BIO_free);
					QSharedPointer<X509_CRL> exported(PEM_read_bio_X509_CRL(input.data(),
								nullptr, nullptr, nullptr), X509_CRL_free);
					pemVerified = exported && X509_CRL_verify(exported.data(), pub) == 1;
					same = exported && list && X509_CRL_match(exported.data(), list.data()) == 0;
				}
			}
			ERR_clear_error();
			Database.close();
		}
		const bool cleanPem = pem.startsWith("-----BEGIN ") &&
			pem.count("-----BEGIN ") == 1 &&
			pem.trimmed().endsWith(crl ? "-----END X509 CRL-----" : "-----END CERTIFICATE-----");
		qInfo("worker=%d exit=%d out=%d err=%d outError=%d errError=%d info=%d "
			"pemBytes=%d cleanPem=%d newCerts=%d newCrls=%d done=%d crlNo=%ld "
			"verified=%d slots=%d opens=%d closes=%d state=%d prompts=%d logins=%d "
			"private=%d signInit=%d signs=%d pendingError=%d finalize=%d "
			"sigBytes=%d pemVerified=%d same=%d legacyWarning=%d critical=%d",
			helper, proc.exitCode(), int(out.size()), int(err.size()), outError, errError,
			out.contains("Information"), int(file.size()), cleanPem, certs, crls, done,
			number, verified, int(calls.count("slots")), int(calls.count("open")),
			int(calls.count("close")), int(calls.count("state")), int(calls.count("prompt")),
			int(calls.count("login")), int(calls.count("private")), int(calls.count("sign-init")),
			int(calls.count("sign")), int(calls.count("pending-error")),
			int(calls.count("finalize")), signatureBytes, pemVerified, same,
			err.contains("Legacy provider NOT loaded"), err.contains("Critical:"));

		QCOMPARE(calls.count("slots") > 0, token);
		QCOMPARE(calls.count("state"), token && scenario != "absent" ? 1 : 0);
		QCOMPARE(calls.count("prompt"), helper ? 1 : 0);
		QCOMPARE(calls.count("login"), scenario == "login" ? 1 : 0);
		QCOMPARE(calls.count("private"), scenario == "sign" ? 1 : 0);
		QCOMPARE(calls.count("sign-init"), scenario == "sign" ? 1 : 0);
		QCOMPARE(calls.count("sign"), scenario == "sign" ? 1 : 0);
		QStringList problems;
		if (calls.count("open") != calls.count("close"))
			problems << "unbalanced sessions";
		if (failed) {
			if (!guard && !proc.exitCode())
				problems << "success status on failure";
			if (!guard && !errError)
				problems << "missing stderr diagnostic";
			if (!guard && !out.isEmpty())
				problems << "unexpected stdout on failure";
			if (guard && out.contains("Information"))
				problems << "false success notice";
			if (QFileInfo::exists(dir.filePath("out.pem")) ||
					QFileInfo::exists(dir.filePath("missing/out.pem")))
				problems << "unexpected output file";
			if (!invalid && (outcome == Failure || guard) &&
					(certs || crls || done || number != initialNumber))
				problems << "unexpected persisted state";
			if (scenario == "sign" && (certs || crls || !file.isEmpty() ||
					out.contains("-----BEGIN ")))
				problems << "output after rejected signature";
		} else {
			if (proc.exitCode() || outError || errError)
				problems << "unexpected failure";
			if (outcome == Query) {
				const char *expected = options.contains("--version") ? "Version" :
					options.contains("--help") ? "Usage" : "Issuer";
				if (!out.contains(expected))
					problems << "missing query result";
			}
			if (success) {
				if (!verified || certs != int(!crl) || crls != int(crl) ||
						done != !crl || number != initialNumber + int(crl))
					problems << "invalid persisted result";
				if (!cleanPem || !same || !pemVerified)
					problems << "PEM output is missing, mixed or incorrect";
			}
		}
		QVERIFY2(problems.isEmpty(), qPrintable(problems.join(", ")));
	}

	void crlFailureKeepsIssuerState()
	{
		QTemporaryDir dir;
		QVERIFY(dir.isValid());
		const QString db = dir.filePath("issuer.xdb");
		QVERIFY(QFile::copy(fixture(true), db));
		QVERIFY(QFile::setPermissions(db, QFileDevice::ReadOwner |
			QFileDevice::WriteOwner));
		qputenv("XCA_TEST_SCENARIO", "sign");
		qputenv("XCA_TEST_MODULUS", modulus);
		PwDialogCore::cmdline_passwd = marker;
		Database.open(db);
		QVERIFY(Database.isOpen());
		pki_x509 *issuer = nullptr;
		for (auto *cert : Store.getAll<pki_x509>()) {
			if (cert->getIntName() == "Issuer")
				issuer = cert;
		}
		QVERIFY(issuer);
		QCOMPARE(issuer->getCrlNumber().getLong(), initialNumber);
		crljob task(issuer);
		auto *crls = Database.model<db_crl>();
		QVERIFY(crls);
		auto *created = crls->newCrl(task, QString());
		qInfo("same-session result=%d crlNo=%ld", created != nullptr,
			issuer->getCrlNumber().getLong());
		QVERIFY(created == nullptr);
		QCOMPARE(issuer->getCrlNumber().getLong(), initialNumber);
		QVERIFY(Store.getAll<pki_crl>().isEmpty());
		QSqlQuery query;
		QVERIFY(query.exec("SELECT crlNo FROM authority"));
		QVERIFY(query.next());
		QCOMPARE(query.value(0).toLongLong(), qlonglong(initialNumber));
		query.finish();
		Database.close();
	}

	void crlRequiresPrivateKey()
	{
		QTemporaryDir dir;
		QVERIFY(dir.isValid());
		const QString db = dir.filePath("issuer.xdb");
		QVERIFY(QFile::copy(fixture(false), db));
		QVERIFY(QFile::setPermissions(db, QFileDevice::ReadOwner |
			QFileDevice::WriteOwner));
		PwDialogCore::cmdline_passwd = marker;
		Database.open(db);
		QVERIFY(Database.isOpen());
		pki_x509 *issuer = nullptr;
		for (auto *cert : Store.getAll<pki_x509>()) {
			if (cert->getIntName() == "Issuer")
				issuer = cert;
		}
		QVERIFY(issuer);
		pki_crl list;
		list.createCrl("Unsigned", issuer);
		const digest hash = digest::getDefault();
		bool rejected = false;
		try { list.sign(nullptr, hash); } catch (const errorEx &) { rejected = true; }
		QVERIFY(rejected);
		QScopedPointer<pki_key> publicKey(issuer->getPubKey());
		QVERIFY(publicKey && publicKey->isPubKey());
		rejected = false;
		try { list.sign(publicKey.data(), hash); } catch (const errorEx &) { rejected = true; }
		QVERIFY(rejected);
		Database.close();
	}
};

int main(int argc, char **argv)
{
	QCoreApplication app(argc, argv);
	if (argc > 1 && QByteArray(argv[1]) == "--scripted-pin") {
		QLoggingCategory::setFilterRules("*.debug=false");
		Settings.clear();
		xcaWarning::setGui(new xcaWarningCore);
		PwDialogCore::setGui(new ScriptedPin);
		pki_multi *items = nullptr;
		argv[1] = argv[0];
		int code = read_cmdline(argc - 1, argv + 1, true, &items);
		delete items;
		Database.close();
		PwDialogCore::setGui(nullptr);
		xcaWarning::setGui(nullptr);
		return code;
	}
	test_cli_status suite;
	return QTest::qExec(&suite, argc, argv);
}

#include "test_cli_status.moc"
