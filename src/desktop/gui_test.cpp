#define main soluneDesktopApplicationMain
#include "main.cpp"
#include <QProxyStyle>
#undef main
#include <QtTest/QTest>
#include <cstdio>

namespace {

[[noreturn]] void fail(const char *message) {
    std::fprintf(stderr, "desktop test failed: %s\n", message);
    std::exit(1);
}

void check(bool condition, const char *message) {
    if (!condition) fail(message);
}

void check(const char *error) {
    if (error) fail(error);
}

void activateClipboardSurface(const char *ready) {
    QDialog surface;
    surface.setWindowTitle("Solune clipboard fixture");
    surface.resize(500, 300);
    auto *layout = new QVBoxLayout(&surface);
    auto *button = new QPushButton("Select fixture input");
    layout->addWidget(button);
    QObject::connect(button, &QPushButton::clicked, &surface, &QDialog::accept);
    QTimer::singleShot(10000, &surface, &QDialog::reject);
    QTimer::singleShot(400, &surface, [ready] {
        std::puts(ready);
        std::fflush(stdout);
    });
    check(surface.exec() == QDialog::Accepted, "Wayland seat sent a real button event");
}

void waylandClipboard() {
    QWidget parent;
    parent.resize(500, 300);
    parent.show();
    Clipboard clipboard(&parent);
    activateClipboardSurface("wayland-main-ready");
    clipboard.copy("Solune timed clipboard value", 1);
    check(QApplication::clipboard()->text() == "Solune timed clipboard value", "Wayland clipboard copy");
    QPointer<QMimeData> previous(const_cast<QMimeData *>(QApplication::clipboard()->mimeData()));
    QTest::qWait(1200);
    check(!previous || QApplication::clipboard()->mimeData() != previous.data(),
          "Wayland expiry withdraws Solune's own offer");
    if (!QApplication::clipboard()->text().isEmpty())
        std::puts("Compositor restored clipboard data it read before expiry");

    activateClipboardSurface("wayland-main-second-ready");
    clipboard.copy("Solune previous clipboard offer", 4);
    QProcess other;
    other.start(QCoreApplication::applicationFilePath(), {"--wayland-clipboard-owner"});
    check(other.waitForStarted(2000), "start another Wayland clipboard client");
    QElapsedTimer clock;
    clock.start();
    QByteArray child_output;
    while (!child_output.contains("wayland-owner-active") && clock.elapsed() < 11000) {
        QTest::qWait(50);
        auto chunk = other.readAllStandardOutput();
        if (!chunk.isEmpty()) {
            std::fwrite(chunk.data(), 1, size_t(chunk.size()), stdout);
            std::fflush(stdout);
            child_output += chunk;
        }
    }
    check(child_output.contains("wayland-owner-active"), "other Wayland client set its selection");
    QTest::qWait(4300);
    const auto retained = QApplication::clipboard()->text();
    other.terminate();
    if (!other.waitForFinished(2000)) {
        other.kill();
        other.waitForFinished(2000);
    }
    check(retained == "Independent Wayland selection", "preserve new Wayland owner");
    std::puts("Wayland two-process clipboard checks passed");
}

class DesktopTestAccess {
public:
    static void openSsh(const QString &helper) {
        const auto run = [&](const QString &error) {
            if (!error.isEmpty()) fail(qPrintable(error));
        };
        const QByteArray passphrase = "synthetic SSH passphrase";
        QByteArray secret, public_key, signature, output;
        ssh::Workspace generator(helper);
        run(generator.generate("ed25519", 0, passphrase, secret, public_key));
        check(ssh::protectedKey(secret) && ssh::publicLine(public_key), "protected SSH keypair");
        ssh::Workspace imported(helper);
        run(imported.derive(secret, passphrase, output));
        check(output.trimmed().split(char(32)).value(1) ==
              public_key.trimmed().split(char(32)).value(1),
              "OpenSSH derived public key");
        ssh::Workspace signer(helper);
        run(signer.sign(secret, passphrase, "file", "synthetic SSH message", signature));
        check(signature.startsWith("-----BEGIN SSH SIGNATURE-----"), "OpenSSH signature");
        ssh::Workspace verifier(helper);
        output.clear();
        run(verifier.verify(public_key, "file", "demo", "synthetic SSH message", signature, output));
        ssh::Workspace negative(helper);
        check(!negative.verify(public_key, "file", "demo", "altered", signature, output).isEmpty(),
              "OpenSSH rejects changed message");
        QByteArray subject_secret, subject_public, certificate;
        ssh::Workspace subject(helper);
        run(subject.generate("ed25519", 0, {}, subject_secret, subject_public));
        ssh::Workspace authority(helper);
        run(authority.issueCertificate(secret, passphrase, subject_public, "test-cert",
                                       "tester", false, 1, certificate));
        ssh::Workspace inspector(helper);
        output.clear();
        run(inspector.certificateDetails(certificate, output));
        check(output.contains("test-cert") && output.contains("tester"), "OpenSSH certificate detail");
        wipe(subject_secret);

        QTemporaryDir sockets("/dev/shm/solune-agent-test-XXXXXX");
        check(sockets.isValid(), "test agent socket directory");
        QProcess agent;
        const auto socket_path = sockets.filePath("agent.sock");
        agent.start("ssh-agent", {"-D", "-a", socket_path});
        check(agent.waitForStarted(), "start isolated SSH agent");
        for (int retry = 0; retry < 100 && !QFileInfo::exists(socket_path); ++retry) QTest::qWait(10);
        check(QFileInfo::exists(socket_path), "agent socket exists");
        qputenv("SSH_AUTH_SOCK", QFile::encodeName(socket_path));
        ssh::Workspace client(helper);
        const auto add_error = client.add(secret, passphrase, 1);
        QByteArray agent_signature, agent_keys;
        const auto list_error = add_error.isEmpty() ? client.listAgent(agent_keys) : QString{};
        const auto agent_sign_error = add_error.isEmpty()
            ? client.signFromAgent(public_key, "file", "synthetic SSH message", agent_signature)
            : QString{};
        const auto remove_error = add_error.isEmpty() ? client.remove(public_key) : QString{};
        agent.terminate();
        if (!agent.waitForFinished(2000)) {
            agent.kill();
            agent.waitForFinished(2000);
        }
        run(add_error);
        run(list_error);
        run(agent_sign_error);
        check(agent_keys.contains("ssh-ed25519") &&
              agent_signature.startsWith("-----BEGIN SSH SIGNATURE-----"),
              "external agent public listing and signing");
        run(remove_error);
        wipe(secret);
    }

    static void hardwareVault(const QString &directory, const QString &tool) {
        SoluneHardwareKey key{};
        check(solune_hardware_new(2, true, false, &key.spec));
        if (!tool.isEmpty()) {
            const auto absent = hardware::response(key, tool);
            check(!absent.isEmpty(), "real ykchalresp fails closed without a device");
        }
        // A test fixture exercises the envelope API independently of the device transport.
        for (size_t index = 0; index < sizeof(key.response); ++index)
            key.response[index] = static_cast<unsigned char>(index + 77);
        const auto path = QFile::encodeName(directory + "/hardware-vault.sol");
        const QByteArray password = "synthetic composite factor";
        SoluneSession *session{};
        check(solune_open_with_hardware(path.constData(), span(password), nullptr,
                                        &key, true, {19456, 2, 1}, &session));
        solune_close(session);
        SoluneHardwareSpec enrolled{};
        bool required = false;
        check(solune_hardware_probe(path.constData(), &enrolled, &required));
        check(required && enrolled.slot == 2 && enrolled.flags == 1 &&
              std::memcmp(enrolled.challenge, key.spec.challenge, sizeof(enrolled.challenge)) == 0,
              "hardware preflight reads enrolled challenge");
        check(solune_open(path.constData(), span(password), nullptr, false, {}, &session) != nullptr,
              "enrolled vault requires hardware");
        check(solune_open_with_hardware(path.constData(), span(password), nullptr,
                                        &key, false, {}, &session));
        const auto recovery = QFile::encodeName(directory + "/independent-recovery.sol");
        const QByteArray recovery_password = "synthetic independent recovery password";
        check(solune_recovery_copy(session, recovery.constData(), span(recovery_password),
                                   nullptr, {19456, 2, 1}));
        solune_close(session);
        check(solune_open(recovery.constData(), span(recovery_password), nullptr, false, {}, &session));
        solune_close(session);
        solune_wipe(key.response, sizeof(key.response));
    }

    static void openPgp() {
        openpgp::Engine producer;
        QString fingerprint;
        const QByteArray passphrase = "synthetic test OpenPGP passphrase";
        check(producer.generate("Solune Test <solune@example.invalid>", "1d",
                                passphrase, fingerprint).isEmpty(), "GnuPG key generation");
        QByteArray public_key, secret_key, ciphertext, signature, decrypted, status;
        check(producer.exportKey(fingerprint, false, passphrase, public_key).isEmpty(),
              "OpenPGP public export");
        check(producer.exportKey(fingerprint, true, passphrase, secret_key).isEmpty(),
              "OpenPGP private export");
        const QByteArray data("synthetic binary\x00message", 24);
        openpgp::Engine public_only;
        check(public_only.importKey(public_key).isEmpty(), "OpenPGP public import");
        openpgp::Engine second;
        QString second_fingerprint, identified;
        QByteArray second_public;
        check(second.generate("Other Solune Test <other@example.invalid>", "1d",
                              passphrase, second_fingerprint).isEmpty(), "second OpenPGP recipient");
        check(second.exportKey(second_fingerprint, false, passphrase, second_public).isEmpty(),
              "additional recipient export");
        check(public_only.identify(second_public, identified).isEmpty() &&
              identified == second_fingerprint, "identify one key in a multi-key operation");
        check(public_only.importKey(second_public).isEmpty(), "additional recipient import");
        check(public_only.run({"--trust-model", "always", "--recipient", fingerprint, "--recipient",
                               second_fingerprint,
                               "--encrypt"}, data, ciphertext).isEmpty(), "OpenPGP encryption");
        openpgp::Engine private_key;
        check(private_key.importKey(secret_key).isEmpty(), "OpenPGP private import");
        check(private_key.run({"--decrypt"}, ciphertext, decrypted, &passphrase, &status).isEmpty() &&
              decrypted == data && status.contains("[GNUPG:] DECRYPTION_OKAY"),
              "OpenPGP decryption");
        wipe(decrypted);
        status.clear();
        check(second.run({"--decrypt"}, ciphertext, decrypted, &passphrase, &status).isEmpty() &&
              decrypted == data, "additional recipient decryption");
        check(private_key.run({"--local-user", fingerprint, "--detach-sign"}, data,
                              signature, &passphrase).isEmpty(), "OpenPGP detached signature");
        status.clear();
        check(public_only.verify(data, signature, status).isEmpty() &&
              !openpgp::validSigner(status).isEmpty(), "OpenPGP detached verification");
        const auto pgpony = qEnvironmentVariable("SOLUNE_TEST_PGPONY");
        if (!pgpony.isEmpty())
            pgponyInterop(pgpony, producer, data, passphrase, public_key, secret_key,
                          ciphertext, signature);
        check(!public_only.verify("changed", signature, status).isEmpty(),
              "OpenPGP altered message rejection");
        QByteArray cleartext;
        status.clear();
        check(private_key.run({"--local-user", fingerprint, "--clearsign"}, "cleartext fixture",
                              cleartext, &passphrase).isEmpty(), "OpenPGP cleartext signature");
        check(public_only.verify(cleartext, {}, status).isEmpty() &&
              !openpgp::validSigner(status).isEmpty(), "OpenPGP cleartext verification");
        check(!producer.revocationPath(fingerprint).isEmpty(), "generated revocation certificate");
        QByteArray changed;
        check(private_key.run({"--quick-add-uid", "--", fingerprint,
                               "Solune Other UID <solune-uid@example.invalid>"}, {}, changed,
                              &passphrase).isEmpty(), "OpenPGP user ID addition");
        check(private_key.run({"--quick-set-expire", fingerprint, "2d", "*"}, {}, changed,
                              &passphrase).isEmpty(), "OpenPGP expiration update");
        check(private_key.run({"--quick-set-expire", fingerprint, "2d"}, {}, changed,
                              &passphrase).isEmpty(), "OpenPGP primary expiration update");
        check(second.importKey(public_key).isEmpty() &&
              second.run({"--local-user", second_fingerprint, "--quick-sign-key", fingerprint},
                         {}, changed, &passphrase).isEmpty(), "OpenPGP local certification");
        wipe(secret_key);
        wipe(decrypted);
    }

    static void passphrase(const QString &path) {
        const auto wordlist = QFile::encodeName(path);
        QByteArray result(512, char(0));
        size_t length{};
        check(solune_generate_encoded(reinterpret_cast<unsigned char *>(result.data()),
                                        size_t(result.size()), 5, 6, wordlist.constData(), &length));
        result.truncate(qsizetype(length));
        QFile inventory(path);
        check(inventory.open(QIODevice::ReadOnly), "passphrase wordlist");
        const auto words = inventory.readAll().split(char(10));
        const auto generated = result.split(char(32));
        check(generated.size() == 6, "passphrase has six words");
        for (auto word : generated) {
            check(words.contains(word), "passphrase word from configured list");
            wipe(word);
        }
        wipe(result);
    }

    static void run(const QString &fixture_dir, const QString &screenshot, int count) {
        const auto startup = std::chrono::steady_clock::now();
        auto *window = new Window;
        window->theme_ = 2;
        window->style();
        window->show();
        QTest::qWait(80);
        const auto path = fixture_dir + "/fixture.sol";
        const auto encoded = QFile::encodeName(path);
        const QByteArray password = "synthetic test credential";
        check(solune_open(encoded.constData(), span(password), nullptr, true, {19456, 2, 1},
                          &window->session_));
        window->path_ = path;
        window->switchPage();
        uint64_t first = 0;
        for (int n = 0; n < count; ++n) {
            SoluneEntry draft{};
            const QByteArray title = n == 0 ? "Atlas engineering" :
                (n == 1 ? "Cloud operations" : QByteArray("Identity ") + QByteArray::number(n));
            const QByteArray account = n == 0 ? "elena" : "operator";
            const QByteArray website = "https://atlas.example";
            const QByteArray folder = n < 3 ? "Work/Infrastructure" : "Work/Services";
            const QByteArray tags = "work, verified";
            const QByteArray secret = "unindexed-fixture-password";
            draft.kind = n == 0 ? 0 : uint8_t(n % types.size());
            draft.favorite = n == 0;
            draft.fields[Title] = span(title);
            draft.fields[Account] = span(account);
            draft.fields[Target] = span(website);
            draft.fields[Folder] = span(folder);
            draft.fields[Tags] = span(tags);
            draft.fields[Secret] = span(secret);
            uint64_t id = 0;
            check(solune_put(window->session_, &draft, &id));
            if (n == 0) first = id;
        }
        const int attachment_mib = qEnvironmentVariableIntValue("SOLUNE_TEST_ATTACHMENT_MIB");
        if (attachment_mib > 0) {
            check(attachment_mib <= 32, "benchmark attachment limit");
            QFile artifact(fixture_dir + "/synthetic-attachment.bin");
            check(artifact.open(QIODevice::WriteOnly | QIODevice::NewOnly) &&
                  artifact.resize(qint64(attachment_mib) * 1024 * 1024), "benchmark attachment file");
            artifact.close();
            const auto path_bytes = QFile::encodeName(artifact.fileName());
            check(solune_attach(window->session_, first, span(QByteArray("benchmark.bin")),
                                path_bytes.constData()));
        }
        QElapsedTimer elapsed;
        elapsed.start();
        window->rebuild(first);
        const auto build_ms = elapsed.elapsed();
        const auto loaded = memory();
        check(window->filter_->rowCount() == count, "entry count");
        check(window->inspector_title_->text() == "Atlas engineering", "selected inspector");
        check(!window->inspector_content_->findChildren<QLabel *>().isEmpty(), "field cards");
        for (auto *field : window->inspector_content_->findChildren<QLabel *>())
            check(!field->text().contains("unindexed-fixture-password"), "default concealment");
        window->reveal_buttons_.value(Secret)->click();
        check(!window->reveals_.isEmpty(), "reveal action");
        window->conceal();
        check(window->reveals_.isEmpty(), "conceal action");
        window->search_->setText("UNINDEXED-FIXTURE-PASSWORD");
        check(window->filter_->rowCount() == 0, "secret excluded from search");
        elapsed.restart();
        window->search_->setText("ATLAS ELENA");
        const auto search_ms = elapsed.elapsed();
        check(window->filter_->rowCount() == 1, "case-insensitive metadata query");
        window->search_->clear();
        window->rebuild(first);
        if (count < 100) {
            // Use a deterministic style hint for both desktop backends.
            class MotionStyle : public QProxyStyle {
                int styleHint(StyleHint hint, const QStyleOption *option,
                              const QWidget *widget, QStyleHintReturn *result) const override {
                    return hint == QStyle::SH_Widget_Animation_Duration ? 135
                        : QProxyStyle::styleHint(hint, option, widget, result);
                }
            };
            auto *motion_style = new MotionStyle;
            motion_style->setParent(window);
            window->setStyle(motion_style);
            window->animations_enabled_ = true;
            window->stopTransition();
            window->animateHeading(window->inspector_title_);
            check(window->transition_.state() == QAbstractAnimation::Running, "heading animation starts");
            window->transition_.setCurrentTime(window->transition_.duration());
            check(!window->inspector_title_->graphicsEffect(), "heading animation releases effect");
            window->animations_enabled_ = false;
            window->animateHeading(window->inspector_title_);
            check(!window->inspector_title_->graphicsEffect(), "desktop motion preference respected");
            window->setStyle(nullptr);
            window->animations_enabled_ = true;
            const auto fixture_path = QFile::encodeName(fixture_dir + "/binary-fixture");
            const QByteArray binary = QByteArray::fromHex("00ff0a23");
            check(solune_exchange_write(fixture_path.constData(), span(binary)));
            check(solune_attach(window->session_, first, span(QByteArray("fixture.dat")),
                                fixture_path.constData()));
            check(solune_attachment_count(window->session_) == 1, "add attachment");
            for (const bool json : {false, true}) {
                QByteArray encoded_export;
                check(exchange::encode(window->session_, json, encoded_export), "encode exchange");
                exchange::Drafts imports;
                const QString error = json ? exchange::decodeJson(encoded_export, imports)
                    : exchange::decodeCsv(encoded_export, imports);
                wipe(encoded_export);
                check(error.isEmpty(), "decode exchange");
                check(imports.size() == size_t(count), "exchange row count");
                check(text(imports.front().view().fields[Secret]) == "unindexed-fixture-password",
                      "exchange secret preserved");
            }
            exchange::Drafts fixture;
            const QByteArray csv = "Group,Title,Username,Password,URL,Notes\r\n"
                "Example,\"Multi, line\",demo,\"with\"\"quote\",example.invalid,\"a\nb\"\r\n";
            check(exchange::decodeCsv(csv, fixture).isEmpty(), "parse quoted CSV");
            check(fixture.size() == 1 && text(fixture.front().view().fields[Notes]) == "a\nb",
                  "preserve multiline value");
            exchange::Drafts rejected;
            check(!exchange::decodeCsv("title,unknown\nexample,field", rejected).isEmpty(),
                  "reject unsupported columns");
            const std::array<SoluneEntry, 2> batch{fixture.front().view(), SoluneEntry{}};
            check(solune_import(window->session_, batch.data(), batch.size()) != nullptr &&
                  solune_count(window->session_) == size_t(count), "atomic malformed import");
            const auto keepass_program = qEnvironmentVariable("SOLUNE_TEST_KEEPASSXC");
            if (!keepass_program.isEmpty()) {
                const auto ref = qEnvironmentVariable("SOLUNE_TEST_KEEPASS_FIXTURES");
                for (const bool modern : {false, true}) {
                    const auto file = ref + (modern ? "/Format400.kdbx" : "/Format300.kdbx");
                    QFile source(file);
                    check(source.open(QIODevice::ReadOnly), "read KeePass test fixture");
                    const auto snapshot = source.readAll();
                    QByteArray xml;
                    check(keepass::run(keepass_program, snapshot, modern ? "t" : "a", {}, {}, xml)
                              .isEmpty(), "KeePassXC decrypts reference database");
                    exchange::Drafts imported;
                    keepass::BinaryCache cache;
                    check(keepass::decode(xml, imported, &cache).isEmpty(), "decode KeePass XML");
                    if (modern) {
                        check(imported.size() == 1 && imported.front().fields[Title] == "Format400",
                              "import KDBX4 title");
                        check(xml.contains("Format400") && xml.contains("<Binary"),
                              "source includes custom data and attachments");
                        check(keepass::materialize(keepass_program, snapshot, "t", {}, {}, cache,
                                                   imported) == 0, "obtain KDBX4 attachment bytes");
                        bool custom = false, attachment = false;
                        for (const auto &asset : imported.front().resources) {
                            if (asset.name == "Format400" && asset.kind == 2 &&
                                asset.data == "Format400") custom = true;
                            if (asset.name == "Format400" && asset.kind == 0 &&
                                asset.data == "Format400\n") attachment = true;
                        }
                        check(custom && attachment, "materialize protected custom field and binary");
                    }
                    check(keepass::commit(window->session_, imported, "original XML", xml, snapshot));
                    wipe(xml);
                }
                check(solune_attachment_count(window->session_) == 6, "retain source and legacy binary");
                check(solune_custom_count(window->session_) >= 1, "preserve KeePass custom field");
                QFile keyfile_vault(ref + "/KeyFileProtectedNoPassword.kdbx");
                check(keyfile_vault.open(QIODevice::ReadOnly), "read KeePass keyfile fixture");
                QByteArray unlocked;
                check(keepass::run(keepass_program, keyfile_vault.readAll(), {},
                                  ref + "/KeyFileProtectedNoPassword.key", {}, unlocked)
                          .isEmpty() && unlocked.contains("entry1"), "KeePass keyfile-only unlock");
                wipe(unlocked);
                QByteArray xml;
                check(keepass::encode(window->session_, xml).isEmpty(), "encode native KDBX export");
                const auto exported = fixture_dir + "/published.kdbx";
                const auto export_error = keepass::seal(keepass_program, xml, "sample KDBX password",
                                                        {}, exported);
                wipe(xml);
                if (!export_error.isEmpty()) fail(qPrintable(export_error));
                QFile reopened(exported);
                check(reopened.open(QIODevice::ReadOnly), "open generated KDBX");
                const auto output = reopened.readAll();
                check(keepass::run(keepass_program, output, "sample KDBX password", {}, {}, xml)
                          .isEmpty() && xml.contains("Atlas engineering"), "KeePass opens export");
                wipe(xml);
            }
        }
        if (!screenshot.isEmpty()) {
            QTest::qWait(80);
            check(window->grab().save(screenshot), "save workspace screenshot");
        }

        window->markDirty(true);
        check(window->save(), "initial save");
        check(QFileInfo::exists(path + ".bak"), "encrypted automatic backup");
        SoluneSession *competing = nullptr;
        check(solune_open(encoded.constData(), span(password), nullptr, false, {}, &competing));
        SoluneEntry opened{};
        check(solune_get(competing, first, &opened) &&
              text(opened.fields[Secret]) == "unindexed-fixture-password", "reopen stored secret");
        if (count < 100) {
            const auto attachment_file = QFile::encodeName(fixture_dir + "/exported-attachment");
            check(solune_extract(competing, first, 0, attachment_file.constData()));
            QFile binary(QString::fromLocal8Bit(attachment_file));
            check(binary.open(QIODevice::ReadOnly) && binary.readAll() == QByteArray::fromHex("00ff0a23"),
                  "extracted attachment bytes");
        }
        window->changeStatus(first, 2);
        check(window->save(), "publish new snapshot");
        bool uncertain = false;
        const char *conflict = solune_save(competing, &uncertain);
        check(conflict && QByteArray(conflict) == "VaultChanged", "detect competing writer");
        solune_close(competing);
        const QByteArray rotated = "rotated synthetic password";
        if (count < 100) {
            check(solune_rotate(window->session_, span(rotated), nullptr, {19456, 2, 1}, &uncertain));
            const auto backup_path = QFile::encodeName(path + ".bak");
            check(solune_open(backup_path.constData(), span(password), nullptr, false, {}, &competing));
            solune_close(competing);
            const char *old = solune_open(encoded.constData(), span(password), nullptr, false, {},
                                         &competing);
            check(old && QByteArray(old) == "AuthenticationFailed", "reject rotated password");
        }
        window->release();
        check(window->stack_->currentIndex() == 0 && window->items_->rowCount() == 0,
              "lock clears catalog");
        if (count < 100) {
            QTimer::singleShot(0, window, [rotated] {
                auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
                check(dialog != nullptr, "unlock dialog shown");
                for (auto *input : dialog->findChildren<QLineEdit *>())
                    if (input->echoMode() == QLineEdit::Password) input->setText(QString::fromUtf8(rotated));
                auto *buttons = dialog->findChild<QDialogButtonBox *>();
                check(buttons != nullptr, "unlock action present");
                buttons->button(QDialogButtonBox::Ok)->click();
            });
            window->openPath(path);
            check(window->session_ && window->stack_->currentIndex() == 1, "unlock action");
            const auto before = solune_count(window->session_);
            QTimer::singleShot(0, window, [] {
                auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
                check(dialog != nullptr, "entry dialog shown");
                dialog->findChildren<QLineEdit *>().first()->setText("Keyboard workflow fixture");
                auto *buttons = dialog->findChild<QDialogButtonBox *>();
                check(buttons != nullptr, "entry save action present");
                buttons->button(QDialogButtonBox::Save)->click();
            });
            window->edit(true);
            check(solune_count(window->session_) == before + 1, "entry editor persists changes");
            check(window->save(), "save after editing dialog");
            window->release();
        }

        const bool separate_clipboard = qEnvironmentVariableIsSet("SOLUNE_TEST_ISOLATED_CLIPBOARD");
        if (QGuiApplication::platformName() == "offscreen" || separate_clipboard) {
            window->clipboard_.copy("synthetic clipboard test", 1);
            check(QApplication::clipboard()->text() == "synthetic clipboard test", "clipboard copy");
            QTest::qWait(1200);
            check(QApplication::clipboard()->text().isEmpty(), "clipboard expiration");
            window->clipboard_.copy("synthetic clipboard test", 1);
            QApplication::clipboard()->setText("new clipboard content");
            QTest::qWait(1200);
            check(QApplication::clipboard()->text() == "new clipboard content",
                  "preserve subsequent clipboard content");
            if (separate_clipboard) {
                window->clipboard_.copy("Solune's previous text", 1);
                QProcess other;
                other.start(QCoreApplication::applicationFilePath(), {"--clipboard-owner"});
                check(other.waitForStarted(2000) && other.waitForReadyRead(3000) &&
                      other.readAllStandardOutput().contains("clipboard-owned"),
                      "separate process claims clipboard ownership");
                QTest::qWait(1200);
                const auto retained = QApplication::clipboard()->text();
                other.terminate();
                if (!other.waitForFinished(2000)) {
                    other.kill();
                    other.waitForFinished(2000);
                }
                check(retained == "Other process selection",
                      "expiration respects a different X11 clipboard owner");
            }
        }
        delete window;
        const auto total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - startup).count();
        const auto locked = memory();
        std::printf("%s: %d credentials, model %lld ms, search %lld ms, test %lld ms, "
                    "loaded RSS %lld KiB PSS %lld KiB, post-lock RSS %lld KiB PSS %lld KiB\n",
            qPrintable(QGuiApplication::platformName()), count,
            static_cast<long long>(build_ms), static_cast<long long>(search_ms),
            static_cast<long long>(total_ms), loaded.first, loaded.second,
            locked.first, locked.second);
    }

private:
    static void pgponyInterop(const QString &program, openpgp::Engine &engine,
                              const QByteArray &message, const QByteArray &passphrase,
                              const QByteArray &public_key, const QByteArray &private_key,
                              const QByteArray &ciphertext, const QByteArray &signature) {
        QTemporaryDir area("/dev/shm/solune-pgpony-test-XXXXXX");
        check(area.isValid(), "PGPony isolated test directory");
        const auto stage = [&](const QString &name, const QByteArray &data) {
            const auto path = area.filePath(name);
            check(solune_exchange_write(QFile::encodeName(path).constData(), span(data)));
            return path;
        };
        const auto cert = stage("certificate.asc", public_key);
        const auto private_material = stage("secret.asc", private_key);
        const auto signed_data = stage("signature.asc", signature);
        const auto secret = stage("passphrase", passphrase);
        const auto command = [&](const QStringList &operation, const QByteArray &input) {
            QProcess process;
            auto environment = QProcessEnvironment::systemEnvironment();
            for (const char *key : {"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"})
                environment.insert(key, area.path());
            process.setProcessEnvironment(environment);
            process.start(program, QStringList{"sop"} + operation);
            check(process.waitForStarted(5000), "PGPony SOP starts");
            check(process.write(input) == input.size(), "PGPony SOP receives input");
            process.closeWriteChannel();
            check(process.waitForFinished(30000) && process.exitStatus() == QProcess::NormalExit &&
                  process.exitCode() == 0, "PGPony SOP interoperates");
            return process.readAllStandardOutput();
        };
        check(!command({"verify", signed_data, cert}, message).isEmpty(),
              "PGPony verifies a Solune detached signature");
        auto opened = command({"decrypt", "--with-key-password", secret, private_material},
                               ciphertext);
        check(opened == message, "PGPony decrypts a Solune message");
        wipe(opened);
        const auto encrypted = command({"encrypt", cert}, message);
        check(engine.run({"--decrypt"}, encrypted, opened, &passphrase).isEmpty() &&
              opened == message, "Solune decrypts a PGPony message");
        wipe(opened);
    }

    static std::pair<qlonglong, qlonglong> memory() {
        qlonglong rss = 0, pss = 0;
        QFile file("/proc/self/smaps_rollup");
        if (file.open(QIODevice::ReadOnly)) {
            while (true) {
                const auto line = file.readLine();
                if (line.isEmpty()) break;
                if (line.startsWith("Rss:")) rss = line.simplified().split(char(32)).at(1).toLongLong();
                if (line.startsWith("Pss:")) pss = line.simplified().split(char(32)).at(1).toLongLong();
            }
        }
        return {rss, pss};
    }
};

} // namespace

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    app.setOrganizationName("SoluneTest");
    app.setApplicationName("SoluneTest");
    if (app.arguments().contains("--wayland-clipboard-test")) {
        waylandClipboard();
        return 0;
    }
    if (app.arguments().contains("--wayland-clipboard-owner")) {
        app.setQuitOnLastWindowClosed(false);
        activateClipboardSurface("wayland-other-ready");
        QApplication::clipboard()->setText("Independent Wayland selection");
        std::puts("wayland-owner-active");
        std::fflush(stdout);
        QTimer::singleShot(9000, &app, &QCoreApplication::quit);
        return app.exec();
    }
    if (app.arguments().contains("--clipboard-owner")) {
        QApplication::clipboard()->setText("Other process selection");
        std::puts("clipboard-owned");
        std::fflush(stdout);
        QTimer::singleShot(5000, &app, &QCoreApplication::quit);
        return app.exec();
    }
    QTemporaryDir directory;
    check(directory.isValid(), "temporary fixture directory");
    const auto args = app.arguments();
    bool valid = false;
    const int count = args.value(1, "8").toInt(&valid);
    check(valid && count > 1 && count <= 100000, "fixture entry count");
    check(solune_init());
    DesktopTestAccess::run(directory.path(), args.value(2), count);
    if (qEnvironmentVariableIsSet("SOLUNE_TEST_OPENPGP")) DesktopTestAccess::openPgp();
    const QString askpass = qEnvironmentVariable("SOLUNE_TEST_ASKPASS");
    if (!askpass.isEmpty()) DesktopTestAccess::openSsh(askpass);
    const QString words = qEnvironmentVariable("SOLUNE_TEST_WORDLIST");
    if (!words.isEmpty()) DesktopTestAccess::passphrase(words);
    if (count < 100)
        DesktopTestAccess::hardwareVault(directory.path(), qEnvironmentVariable("SOLUNE_TEST_YUBI_NO_DEVICE"));
    solune_shutdown();
    return 0;
}
