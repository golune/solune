#pragma once

namespace ssh {

inline bool protectedKey(const QByteArray &secret) {
    const auto header = secret.indexOf(char(10));
    const auto trailer = secret.lastIndexOf("-----END OPENSSH PRIVATE KEY-----");
    if (header < 0 || trailer <= header) return false;
    auto encoded = secret.mid(header + 1, trailer - header - 1);
    auto binary = QByteArray::fromBase64(encoded);
    wipe(encoded);
    constexpr QByteArrayView marker("openssh-key-v1\0", 15);
    bool encrypted = false;
    if (binary.size() >= 23 && binary.startsWith(marker)) {
        const auto *length_bytes = reinterpret_cast<const unsigned char *>(binary.constData() + 15);
        const uint32_t length = (uint32_t(length_bytes[0]) << 24) |
            (uint32_t(length_bytes[1]) << 16) | (uint32_t(length_bytes[2]) << 8) | length_bytes[3];
        if (length && length <= uint32_t(binary.size() - 19))
            encrypted = QByteArrayView(binary).sliced(19, length) != QByteArrayView("none");
    }
    wipe(binary);
    return encrypted;
}

class Workspace {
public:
    explicit Workspace(QString askpass)
        : directory_("/dev/shm/solune-ssh-XXXXXX"), askpass_(std::move(askpass)) {}

    bool available() const {
        return directory_.isValid() && QFileInfo(askpass_).isExecutable() &&
               !QStandardPaths::findExecutable("ssh-keygen").isEmpty();
    }

    QString run(const QString &tool, const QStringList &args, const QByteArray &input,
                QByteArray &output, const QByteArray *password = nullptr) const {
        if (!available()) return "OpenSSH, the Solune askpass helper and /dev/shm are required.";
        const auto program = QStandardPaths::findExecutable(tool);
        if (program.isEmpty()) return "The requested OpenSSH program is unavailable.";
        if (input.size() > exchange::maxBytes) return "The input exceeds the operation limit.";
        QProcess process;
        QProcess::UnixProcessParameters limits;
        limits.flags = QProcess::UnixProcessFlag::CloseFileDescriptors;
        limits.lowestFileDescriptorToClose = password ? 4 : 3;
        process.setUnixProcessParameters(limits);
        process.setStandardErrorFile(QProcess::nullDevice());
        int descriptor = -1;
        if (password) {
            if (password->size() > 4095 || password->contains(char(10)) ||
                password->contains(char(0))) return "Enter a single-line passphrase up to 4095 bytes.";
            descriptor = ::memfd_create("Solune askpass", MFD_CLOEXEC);
            if (descriptor < 0) return "Could not allocate a passphrase descriptor.";
            auto data = QByteArray(password->constData(), password->size());
            data += char(10);
            ssize_t written;
            do {
                written = ::write(descriptor, data.constData(), size_t(data.size()));
            } while (written < 0 && errno == EINTR);
            wipe(data);
            if (written != password->size() + 1) {
                ::close(descriptor);
                return "Could not write the passphrase descriptor.";
            }
            process.setChildProcessModifier([&process, descriptor] {
                constexpr int inherited = 3;
                if (descriptor != inherited && ::dup2(descriptor, inherited) < 0)
                    process.failChildProcessModifier("dup2", errno);
                if (::fcntl(inherited, F_SETFD, 0) < 0)
                    process.failChildProcessModifier("fcntl", errno);
            });
        }
        auto env = QProcessEnvironment::systemEnvironment();
        env.insert("SSH_ASKPASS", askpass_);
        env.insert("SSH_ASKPASS_REQUIRE", "force");
        process.setProcessEnvironment(env);
        process.start(program, args);
        const bool started = process.waitForStarted(3000);
        auto close_secret = [&] {
            if (descriptor < 0) return;
            const std::array<char, 4096> zeros{};
            const ssize_t written = ::pwrite(descriptor, zeros.data(), zeros.size(), 0);
            if (written != ssize_t(zeros.size())) ::ftruncate(descriptor, 0);
            ::close(descriptor);
        };
        if (!started || process.write(input) != input.size()) {
            if (process.state() != QProcess::NotRunning) {
                process.kill();
                process.waitForFinished(3000);
            }
            close_secret();
            return "Could not start OpenSSH or send it input.";
        }
        process.closeWriteChannel();
        QElapsedTimer clock;
        clock.start();
        do {
            if (process.state() != QProcess::NotRunning) process.waitForReadyRead(50);
            auto chunk = process.readAllStandardOutput();
            if (chunk.size() > exchange::maxBytes - output.size() || clock.elapsed() > 120000) {
                wipe(chunk);
                process.kill();
                process.waitForFinished(3000);
                close_secret();
                wipe(output);
                return "OpenSSH exceeded the operation limits.";
            }
            output += chunk;
            wipe(chunk);
        } while (process.state() != QProcess::NotRunning);
        close_secret();
        if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
            wipe(output);
            return "OpenSSH could not complete the operation. Check the key, passphrase or agent.";
        }
        return {};
    }

    QString generate(const QString &algorithm, int bits, const QByteArray &passphrase,
                     QByteArray &secret, QByteArray &public_key) const {
        QStringList arguments{"-q", "-t", algorithm, "-C", QString{}, "-f",
                              directory_.filePath("identity")};
        if (algorithm != "ed25519") arguments += QStringList{"-b", QString::number(bits)};
        QByteArray unused;
        auto err = run("ssh-keygen", arguments, {}, unused, &passphrase);
        if (!err.isEmpty()) return err;
        if (!read("identity", secret) || !read("identity.pub", public_key))
            return "Could not read the generated keypair.";
        if (!passphrase.isEmpty() && !protectedKey(secret)) {
            wipe(secret);
            return "OpenSSH did not apply the requested key passphrase.";
        }
        return {};
    }

    QString derive(const QByteArray &secret, const QByteArray &passphrase,
                   QByteArray &public_key) const {
        if (!write("identity", secret)) return "Could not stage the private key.";
        return run("ssh-keygen", {"-y", "-f", directory_.filePath("identity")}, {},
                   public_key, &passphrase);
    }

    QString fingerprint(const QByteArray &public_key, QByteArray &result) const {
        if (!write("identity.pub", public_key)) return "Could not stage the public key.";
        return run("ssh-keygen", {"-lf", directory_.filePath("identity.pub"), "-E", "sha256"},
                   {}, result);
    }

    QString certificateDetails(const QByteArray &certificate, QByteArray &result) const {
        if (!write("certificate.pub", certificate)) return "Could not stage the certificate.";
        return run("ssh-keygen", {"-Lf", directory_.filePath("certificate.pub")}, {}, result);
    }

    QString issueCertificate(
        const QByteArray &ca, const QByteArray &passphrase, const QByteArray &public_key,
        const QString &identity, const QString &principals, bool host, int days, QByteArray &result
    ) const {
        if (identity.isEmpty() || identity.size() > 256 || identity.startsWith(QChar(45)) ||
            !QRegularExpression("^[a-zA-Z0-9_.@+-]+(,[a-zA-Z0-9_.@+-]+)*$")
                .match(principals).hasMatch() || principals.size() > 1024 ||
            days < 1 || days > 3650) return "Enter an identifier and comma-separated principals.";
        if (!write("authority", ca) || !write("identity.pub", public_key))
            return "Could not stage the CA and public key.";
        QStringList args{"-q", "-s", directory_.filePath("authority"), "-I", identity,
                         "-n", principals, "-V", "+" + QString::number(days) + "d"};
        if (host) args += "-h";
        args += directory_.filePath("identity.pub");
        QByteArray out;
        auto error = run("ssh-keygen", args, {}, out, &passphrase);
        if (error.isEmpty() && !read("identity-cert.pub", result))
            return "Could not read the generated SSH certificate.";
        return error;
    }

    QString sign(const QByteArray &secret, const QByteArray &passphrase, const QString &domain,
                 const QByteArray &input, QByteArray &result) const {
        if (!write("identity", secret)) return "Could not stage the private key.";
        return run("ssh-keygen", {"-Y", "sign", "-n", domain, "-f", directory_.filePath("identity")},
                   input, result, &passphrase);
    }

    QString signFromAgent(const QByteArray &public_key, const QString &domain,
                          const QByteArray &input, QByteArray &result) const {
        if (!write("agent-sign.pub", public_key)) return "Could not stage the public key.";
        return run("ssh-keygen", {"-Y", "sign", "-n", domain, "-f",
                                  directory_.filePath("agent-sign.pub")}, input, result);
    }

    QString listAgent(QByteArray &result) const {
        return run("ssh-add", {"-L"}, {}, result);
    }

    QString verify(const QByteArray &public_key, const QString &domain, const QString &principal,
                   const QByteArray &input, const QByteArray &signature, QByteArray &status) const {
        if (!QRegularExpression("^[a-zA-Z0-9_.@+-]{1,128}$").match(principal).hasMatch())
            return "Enter one principal without spaces or wildcard characters.";
        if (!write("allowed", principal.toUtf8() + " " + public_key.trimmed() + char(10)) ||
            !write("signature", signature)) return "Could not stage verification data.";
        return run("ssh-keygen", {"-Y", "verify", "-n", domain, "-I", principal,
                    "-f", directory_.filePath("allowed"), "-s", directory_.filePath("signature")},
                   input, status);
    }

    QString add(const QByteArray &key, const QByteArray &passphrase, int lifetime_minutes) const {
        QByteArray unused;
        return run("ssh-add", {"-t", QString::number(lifetime_minutes * 60), "-"}, key,
                   unused, &passphrase);
    }

    QString remove(const QByteArray &key) const {
        QByteArray unused;
        if (!write("identity.pub", key)) return "Could not stage the public key.";
        return run("ssh-add", {"-d", directory_.filePath("identity.pub")}, {}, unused);
    }

private:
    QTemporaryDir directory_;
    const QString askpass_;

    bool write(const QString &name, const QByteArray &data) const {
        auto path = QFile::encodeName(directory_.filePath(name));
        return !solune_exchange_write(path.constData(), span(data));
    }

    bool read(const QString &name, QByteArray &result) const {
        QFile file(directory_.filePath(name));
        if (!file.open(QIODevice::ReadOnly) || file.size() <= 0 || file.size() > 256 * 1024)
            return false;
        result = file.readAll();
        return file.error() == QFileDevice::NoError && result.size() == file.size();
    }
};

inline bool publicLine(const QByteArray &data) {
    const auto normalized = data.trimmed();
    if (normalized.contains(char(10)) || normalized.contains(char(13))) return false;
    const auto type = normalized.split(char(32)).value(0);
    return type.startsWith("ssh-") || type.startsWith("ecdsa-") || type.startsWith("sk-");
}

} // namespace ssh
