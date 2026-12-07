#pragma once

namespace openpgp {

class Engine {
public:
    Engine() : home_("/dev/shm/solune-pgp-XXXXXX"),
               program_(QStandardPaths::findExecutable("gpg")),
               config_(QStandardPaths::findExecutable("gpgconf")) {
        if (home_.isValid()) {
            QFile options(home_.filePath("gpg-agent.conf"));
            if (options.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
                options.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
                constexpr auto settings = "allow-loopback-pinentry\ndefault-cache-ttl 0\n"
                                          "max-cache-ttl 0\nno-allow-external-cache\n";
                valid_ = options.write(settings) == qint64(strlen(settings)) && options.flush();
            }
        }
    }

    ~Engine() {
        if (!used_ || config_.isEmpty() || !home_.isValid()) return;
        QProcess cleanup;
        cleanup.setStandardOutputFile(QProcess::nullDevice());
        cleanup.setStandardErrorFile(QProcess::nullDevice());
        cleanup.start(config_, {"--homedir", home_.path(), "--kill", "all"});
        if (!cleanup.waitForFinished(3000) && cleanup.state() != QProcess::NotRunning) {
            cleanup.kill();
            cleanup.waitForFinished(1000);
        }
    }

    bool available() const {
        return valid_ && !program_.isEmpty() && !config_.isEmpty();
    }

    QString run(const QStringList &arguments, const QByteArray &input, QByteArray &output,
                const QByteArray *password = nullptr, QByteArray *status = nullptr) {
        if (!available()) return "GnuPG, gpgconf and a writable /dev/shm are required.";
        if (input.size() > exchange::maxBytes) return "The input exceeds the operation limit.";
        if (password && (password->size() > 4095 || password->contains(char(10)) ||
                         password->contains(char(0))))
            return "GnuPG passphrases must fit 4095 bytes and use a single line.";
        QStringList options{
            "--no-options", "--homedir", home_.path(), "--batch", "--no-tty", "--yes",
            "--disable-dirmngr", "--no-auto-key-import", "--no-auto-key-retrieve",
            "--auto-key-locate", "clear", "--max-output", QString::number(exchange::maxBytes),
            "--status-fd", "2"
        };
        QProcess process;
        int password_pipe[2]{-1, -1};
        QProcess::UnixProcessParameters process_limits;
        process_limits.flags = QProcess::UnixProcessFlag::CloseFileDescriptors;
        process_limits.lowestFileDescriptorToClose = password ? 4 : 3;
        process.setUnixProcessParameters(process_limits);
        if (password) {
            if (::pipe2(password_pipe, O_CLOEXEC) < 0) return "Could not create a password pipe.";
            process.setChildProcessModifier([&process, descriptor = password_pipe[0]] {
                constexpr int passphrase_fd = 3;
                if (descriptor != passphrase_fd && ::dup2(descriptor, passphrase_fd) < 0) {
                    process.failChildProcessModifier("dup2", errno);
                }
                if (::fcntl(passphrase_fd, F_SETFD, 0) < 0) {
                    process.failChildProcessModifier("fcntl", errno);
                }
            });
            options += QStringList{"--pinentry-mode", "loopback", "--passphrase-fd", "3"};
        }

        used_ = true;
        process.start(program_, options + arguments);
        const bool started = process.waitForStarted(3000);
        bool password_sent = true;
        if (password) {
            if (started) {
                QByteArray line(password->constData(), password->size());
                line += char(10);
                ssize_t sent;
                do {
                    sent = ::write(password_pipe[1], line.constData(), size_t(line.size()));
                } while (sent < 0 && errno == EINTR);
                password_sent = sent == line.size();
                wipe(line);
            }
            ::close(password_pipe[1]);
            ::close(password_pipe[0]);
        }
        if (!started) return "Could not start GnuPG.";
        auto stop = [&] {
            if (process.state() != QProcess::NotRunning) {
                process.kill();
                process.waitForFinished(3000);
            }
            wipe(output);
            if (status) wipe(*status);
        };
        if (!password_sent || process.write(input) != input.size()) {
            stop();
            return "Could not send input to GnuPG.";
        }
        process.closeWriteChannel();
        QElapsedTimer clock;
        clock.start();
        do {
            if (process.state() != QProcess::NotRunning) process.waitForReadyRead(50);
            auto chunk = process.readAllStandardOutput();
            auto diagnostic = process.readAllStandardError();
            if (chunk.size() > exchange::maxBytes - output.size() ||
                (status && diagnostic.size() > 512 * 1024 - status->size()) ||
                clock.elapsed() > 120000) {
                wipe(chunk);
                wipe(diagnostic);
                stop();
                return "GnuPG exceeded the operation limits.";
            }
            output += chunk;
            if (status) *status += diagnostic;
            wipe(chunk);
            wipe(diagnostic);
        } while (process.state() != QProcess::NotRunning);
        if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
            stop();
            return "GnuPG could not complete this operation. Check the key, passphrase and input.";
        }
        return {};
    }

    QString importKey(const QByteArray &key) {
        QByteArray output;
        return run({"--import"}, key, output);
    }

    QString fingerprint(bool secret, QString &result, QString &identity, bool allow_empty = false) {
        QByteArray listing;
        const auto err = run({"--with-colons", "--fixed-list-mode",
                              secret ? "--list-secret-keys" : "--list-keys"}, {}, listing);
        if (!err.isEmpty()) return err;
        return extractFingerprint(listing, result, identity, allow_empty);
    }

    QString identify(const QByteArray &key, QString &fingerprint_out) {
        QByteArray listing;
        const auto error = run({"--with-colons", "--show-keys"}, key, listing);
        if (!error.isEmpty()) return error;
        QString identity;
        return extractFingerprint(listing, fingerprint_out, identity, false);
    }

    static QString extractFingerprint(const QByteArray &listing, QString &result,
                                      QString &identity, bool allow_empty) {
        bool primary = false;
        int keys = 0;
        for (const auto &row : listing.split(char(10))) {
            const auto columns = row.split(char(58));
            if (columns.size() < 10) continue;
            if (columns[0] == "pub" || columns[0] == "sec") {
                primary = true;
                ++keys;
            } else if (columns[0] == "fpr" && primary) {
                result = QString::fromLatin1(columns[9]);
                primary = false;
            } else if (columns[0] == "uid" && identity.isEmpty()) {
                identity = QString::fromUtf8(columns[9]);
            }
        }
        if (keys > 1) return "Import one OpenPGP certificate at a time.";
        if (allow_empty && keys == 0) return {};
        if (keys != 1 || !QRegularExpression("^[A-F0-9]{40,64}$").match(result).hasMatch())
            return "The input does not contain a usable OpenPGP key.";
        return {};
    }

    QString generate(const QString &identity, const QString &expires, const QByteArray &password,
                     QString &fingerprint_out) {
        QByteArray response;
        auto error = run({"--quick-generate-key", "--", identity, "ed25519", "cert,sign", expires},
                         {}, response, &password);
        if (!error.isEmpty()) return error;
        QString stored;
        error = fingerprint(true, fingerprint_out, stored);
        if (!error.isEmpty()) return error;
        return run({"--quick-add-key", fingerprint_out, "cv25519", "encr", expires},
                   {}, response, &password);
    }

    QString exportKey(const QString &fingerprint, bool secret, const QByteArray &password,
                      QByteArray &output) {
        return run({"--armor", secret ? "--export-secret-keys" : "--export", fingerprint},
                   {}, output, secret ? &password : nullptr);
    }

    QString revocationPath(const QString &fingerprint) const {
        if (!QRegularExpression("^[A-F0-9]{40,64}$").match(fingerprint).hasMatch()) return {};
        const auto path = home_.filePath("openpgp-revocs.d/" + fingerprint + ".rev");
        return QFileInfo(path).isFile() ? path : QString{};
    }

    QString inspect(QByteArray &result) {
        return run({"--keyid-format", "long", "--with-fingerprint", "--with-subkey-fingerprint",
                    "--list-keys"}, {}, result);
    }

    QString verify(const QByteArray &message, const QByteArray &signature, QByteArray &status) {
        QByteArray output;
        if (signature.isEmpty()) return run({"--verify"}, message, output, nullptr, &status);
        QTemporaryFile detached(home_.filePath("verification-XXXXXX.sig"));
        if (!detached.open())
            return "Could not stage the detached signature in the temporary keyring.";
        detached.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        const auto written = detached.write(signature);
        const auto flushed = detached.flush();
        detached.close();
        if (written != signature.size() || !flushed) return "Could not write the detached signature.";
        return run({"--verify", detached.fileName(), "-"}, message, output, nullptr, &status);
    }

private:
    QTemporaryDir home_;
    const QString program_, config_;
    bool valid_ = false, used_ = false;
};

inline QString validSigner(const QByteArray &status) {
    constexpr QByteArrayView valid("[GNUPG:] VALIDSIG ");
    for (const auto &line : status.split(char(10))) {
        if (!line.startsWith(valid)) continue;
        const auto fingerprint = line.sliced(valid.size()).split(char(32)).value(0);
        if (QRegularExpression("^[A-F0-9]{40,64}$").match(QString::fromLatin1(fingerprint)).hasMatch())
            return QString::fromLatin1(fingerprint);
    }
    return {};
}

} // namespace openpgp
