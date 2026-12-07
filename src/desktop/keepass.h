#pragma once
namespace keepass {

inline void constrain(QProcess &process) {
    constexpr rlim_t address_space = 1536ULL * 1024 * 1024;
    const rlimit memory{address_space, address_space};
    const rlimit cpu{90, 90};
    const rlimit file{64ULL * 1024 * 1024, 64ULL * 1024 * 1024};
    if (::setrlimit(RLIMIT_AS, &memory) != 0 || ::setrlimit(RLIMIT_CPU, &cpu) != 0 ||
        ::setrlimit(RLIMIT_FSIZE, &file) != 0)
        process.failChildProcessModifier("setrlimit", errno);
}

class InputFile {
public:
    explicit InputFile(QByteArrayView data) {
        descriptor_ = ::memfd_create("Solune KeePass input", MFD_CLOEXEC);
        if (descriptor_ < 0) return;
        while (used_ < data.size()) {
            const auto count = ::write(descriptor_, data.data() + used_, size_t(data.size() - used_));
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return;
            used_ += count;
        }
        valid_ = used_ > 0;
    }

    ~InputFile() {
        if (descriptor_ < 0) return;
        const std::array<char, 16384> zeros{};
        qint64 offset = 0;
        while (offset < used_) {
            const auto out = ::pwrite(descriptor_, zeros.data(),
                size_t(std::min(qint64(zeros.size()), used_ - offset)), offset);
            if (out < 0 && errno == EINTR) continue;
            if (out <= 0) break;
            offset += out;
        }
        ::close(descriptor_);
    }

    bool configure(QProcess &process) const {
        if (!valid_) return false;
        QProcess::UnixProcessParameters limits;
        limits.flags = QProcess::UnixProcessFlag::CloseFileDescriptors;
        limits.lowestFileDescriptorToClose = 4;
        process.setUnixProcessParameters(limits);
        process.setChildProcessModifier([&process, descriptor = descriptor_] {
            constrain(process);
            if (descriptor != 3 && ::dup2(descriptor, 3) < 0)
                process.failChildProcessModifier("dup2", errno);
            if (::fcntl(3, F_SETFD, 0) < 0)
                process.failChildProcessModifier("fcntl", errno);
        });
        return true;
    }

    InputFile(const InputFile &) = delete;
    InputFile &operator=(const InputFile &) = delete;

private:
    int descriptor_ = -1;
    qint64 used_ = 0;
    bool valid_ = false;
};

inline QString run(const QString &program, QByteArrayView database, QByteArray password,
                   const QString &keyfile, const QString &hardware, QByteArray &xml) {
    QProcess process;
    QTemporaryDir input("/dev/shm/solune-kdbx-input-XXXXXX");
    if (!input.isValid()) {
        wipe(password);
        return "Could not prepare the encrypted KeePass snapshot.";
    }
    const auto staged = QFile::encodeName(input.filePath("input.kdbx"));
    const SoluneBytes bytes{reinterpret_cast<const unsigned char *>(database.data()),
                            size_t(database.size())};
    if (const char *error = solune_exchange_write(staged.constData(), bytes)) {
        wipe(password);
        return friendlyError(error);
    }
    QProcess::UnixProcessParameters limits;
    limits.flags = QProcess::UnixProcessFlag::CloseFileDescriptors;
    limits.lowestFileDescriptorToClose = 3;
    process.setUnixProcessParameters(limits);
    process.setChildProcessModifier([&process] { constrain(process); });
    process.setProgram(program);
    QStringList args{"export", "--quiet", "--format", "xml"};
    if (password.isEmpty()) args += "--no-password";
    if (!keyfile.isEmpty()) args += QStringList{"--key-file", QFileInfo(keyfile).absoluteFilePath()};
    if (!hardware.isEmpty()) args += QStringList{"--yubikey", hardware};
    args += QStringList{"--", input.filePath("input.kdbx")};
    process.setArguments(args);
    process.setStandardErrorFile(QProcess::nullDevice());
    process.start();
    if (!process.waitForStarted(3000)) {
        wipe(password);
        return "Could not start keepassxc-cli.";
    }
    if (!password.isEmpty()) {
        password += char(10);
        if (process.write(password) != password.size()) {
            wipe(password);
            process.kill();
            process.waitForFinished(3000);
            return "Could not send the password to KeePassXC.";
        }
    }
    wipe(password);
    process.closeWriteChannel();
    QElapsedTimer elapsed;
    elapsed.start();
    do {
        if (!process.bytesAvailable() && process.state() != QProcess::NotRunning)
            process.waitForReadyRead(100);
        char buffer[16384]{};
        qint64 length = 0;
        while ((length = process.read(buffer, sizeof(buffer))) > 0) {
            if (length > exchange::maxBytes - xml.size()) {
                solune_wipe(reinterpret_cast<unsigned char *>(buffer), sizeof(buffer));
                process.kill();
                process.waitForFinished(3000);
                return "KeePass XML exceeds the 32 MiB import limit.";
            }
            xml.append(buffer, length);
            solune_wipe(reinterpret_cast<unsigned char *>(buffer), size_t(length));
        }
        if (elapsed.elapsed() > 120000) {
            process.kill();
            process.waitForFinished(3000);
            return "KeePassXC did not finish within two minutes.";
        }
    } while (process.state() != QProcess::NotRunning);
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0)
        return "KeePassXC could not unlock or export the database. Check its credentials and format.";
    return {};
}

inline QString folderPart(QString value) {
    value.replace(QChar(47), QChar(0x2215));
    if (value.isEmpty() || value == "." || value == "..") value.prepend("Group ");
    return value;
}

inline void times(QXmlStreamReader &reader, SoluneEntry &entry) {
    bool expires = false;
    qint64 expiration = 0;
    while (reader.readNextStartElement()) {
        const QString name = reader.name().toString();
        const auto value = reader.readElementText();
        if (name == "Expires") {
            expires = value.compare("true", Qt::CaseInsensitive) == 0;
            continue;
        }
        const auto instant = QDateTime::fromString(value, Qt::ISODate);
        qint64 unix_seconds = 0;
        if (instant.isValid()) unix_seconds = instant.toSecsSinceEpoch();
        else {
            const auto field = QByteArray::fromBase64(value.toLatin1(),
                                                       QByteArray::AbortOnBase64DecodingErrors);
            if (field.size() != 8) continue;
            const quint64 seconds = qFromLittleEndian<quint64>(field.constData());
            if (seconds > quint64(std::numeric_limits<qint64>::max())) continue;
            unix_seconds = qint64(seconds) - 62135596800LL;
        }
        if (name == "CreationTime") entry.created = unix_seconds;
        else if (name == "LastModificationTime") entry.modified = unix_seconds;
        else if (name == "LastAccessTime") entry.accessed = unix_seconds;
        else if (name == "ExpiryTime") expiration = unix_seconds;
    }
    if (expires) entry.expiration = std::max(qint64(0), expiration);
}

inline void entryStrings(QXmlStreamReader &reader, exchange::Draft &draft, QByteArray &seed,
                         QByteArray &counter, QByteArray &otp_options, bool &hotp) {
    QString key;
    QString value;
    bool sensitive = false;
    while (reader.readNextStartElement()) {
        const auto name = reader.name();
        if (name == u"Key") key = reader.readElementText();
        else if (name == u"Value") {
            sensitive = reader.attributes().value("ProtectInMemory").compare(
                u"true", Qt::CaseInsensitive) == 0;
            value = reader.readElementText();
        }
        else reader.skipCurrentElement();
    }
    int index = -1;
    if (key == "Title") index = Title;
    else if (key == "UserName") index = Account;
    else if (key == "URL") index = Target;
    else if (key == "Password") index = Secret;
    else if (key == "Notes") index = Notes;
    else if (key == "Solune public data") index = PublicData;
    else if (key == "Solune auxiliary") index = Auxiliary;
    else if (key == "Solune type") {
        bool ok = false;
        const int type = value.toInt(&ok);
        if (ok && type >= 0 && type < int(types.size())) draft.entry.kind = uint8_t(type);
    } else if (key == "Solune state") {
        bool ok = false;
        const int state = value.toInt(&ok);
        if (ok && state >= 0 && state <= 2) draft.entry.status = uint8_t(state);
    } else if (key == "Solune favorite") {
        draft.entry.favorite = value == "1";
    }
    else if (key.compare("otp", Qt::CaseInsensitive) == 0) {
        const QUrl uri(value);
        if (uri.scheme() == "otpauth") {
            const QUrlQuery params(uri);
            seed = params.queryItemValue("secret").toLatin1();
            hotp = uri.host() == "hotp";
            counter = params.queryItemValue("counter").toLatin1();
            const auto algorithm = params.queryItemValue("algorithm").toLatin1().toUpper();
            const auto digits = params.queryItemValue("digits").toLatin1();
            const auto period = params.queryItemValue("period").toLatin1();
            otp_options = (algorithm.isEmpty() ? QByteArray("SHA1") : algorithm) + char(58) +
                          (digits.isEmpty() ? QByteArray("6") : digits);
            if (!hotp) otp_options += char(58) + (period.isEmpty() ? QByteArray("30") : period);
        }
        draft.resources.emplace_back(key.toUtf8(), value.toUtf8(), 2);
    } else if (!key.trimmed().isEmpty()) {
        draft.resources.emplace_back(key.toUtf8(), value.toUtf8(), sensitive ? 2 : 1);
    }
    if (index >= 0) {
        auto &field = draft.fields[size_t(index)];
        wipe(field);
        field = value.toUtf8();
    }
}

inline void readReference(QXmlStreamReader &reader, exchange::Draft &draft) {
    QString name, reference;
    while (reader.readNextStartElement()) {
        if (reader.name() == u"Key") name = reader.readElementText();
        else if (reader.name() == u"Value") {
            reference = reader.attributes().value("Ref").toString();
            reader.skipCurrentElement();
        } else reader.skipCurrentElement();
    }
    if (!name.isEmpty()) draft.references.push_back({name, reference});
}

inline bool readEntry(QXmlStreamReader &reader, const QString &folder, const QString &source_folder,
                      bool recycled, exchange::Drafts &drafts, bool historical = false) {
    if (drafts.size() >= exchange::maxRows - 1) return false;
    exchange::Draft draft;
    draft.entry.status = recycled ? 2 : 0;
    draft.fields[Folder] = folder.toUtf8();
    QByteArray otp_seed, otp_counter, otp_options;
    bool hotp = false;
    while (reader.readNextStartElement()) {
        if (reader.name() == u"Tags") draft.fields[Tags] = reader.readElementText().toUtf8();
        else if (reader.name() == u"Times") times(reader, draft.entry);
        else if (reader.name() == u"String")
            entryStrings(reader, draft, otp_seed, otp_counter, otp_options, hotp);
        else if (reader.name() == u"CustomIconUUID") draft.custom_icon = reader.readElementText();
        else if (reader.name() == u"Binary") readReference(reader, draft);
        else if (reader.name() == u"History" && !historical) {
            while (reader.readNextStartElement()) {
                if (reader.name() != u"Entry") {
                    reader.skipCurrentElement();
                    continue;
                }
                if (!readEntry(reader, folder, source_folder, recycled, draft.revisions, true))
                    return false;
                if (draft.revisions.size() > 10) draft.revisions.erase(draft.revisions.begin());
            }
        }
        else reader.skipCurrentElement();
    }
    const QString original_title = QString::fromUtf8(draft.fields[Title]);
    draft.source_path = source_folder + QChar(47) + original_title;
    if (draft.fields[Title].trimmed().isEmpty()) draft.fields[Title] = "Untitled KeePass entry";
    if (!historical && !otp_seed.isEmpty() && !hotp) {
        exchange::Draft authenticator;
        authenticator.entry = draft.entry;
        authenticator.entry.kind = 5;
        authenticator.fields[Title] = draft.fields[Title] + " (authenticator)";
        for (const int index : {Account, Target, Folder, Tags}) {
            const auto &value = draft.fields[index];
            authenticator.fields[index] = QByteArray(value.constData(), value.size());
        }
        authenticator.fields[Secret] = std::move(otp_seed);
        authenticator.fields[Auxiliary] = std::move(otp_options);
        drafts.push_back(std::move(authenticator));
    }
    if (!historical && !otp_seed.isEmpty() && hotp && !otp_counter.isEmpty()) {
        exchange::Draft authenticator;
        authenticator.entry.kind = 6;
        authenticator.entry.status = draft.entry.status;
        authenticator.fields[Title] = draft.fields[Title] + " (authenticator)";
        authenticator.fields[Folder] = folder.toUtf8();
        authenticator.fields[Secret] = std::move(otp_seed);
        authenticator.fields[Auxiliary] = otp_counter + char(58) + otp_options;
        drafts.push_back(std::move(authenticator));
    }
    wipe(otp_seed);
    wipe(otp_counter);
    drafts.push_back(std::move(draft));
    return !reader.hasError();
}

inline bool readGroup(QXmlStreamReader &reader, const QString &parent, const QString &source_parent,
                      int depth,
                      const QString &recycle_id, bool recycled, exchange::Drafts &drafts) {
    if (depth >= 16) return false;
    QString folder = parent;
    QString source_folder = source_parent;
    while (reader.readNextStartElement()) {
        if (reader.name() == u"Name") {
            folder = parent;
            if (!parent.isEmpty()) folder += QChar(47);
            const auto part = reader.readElementText();
            folder += folderPart(part);
            source_folder = depth > 0 ? source_parent + QChar(47) + part : QString{};
        } else if (reader.name() == u"UUID") {
            const QString uuid = reader.readElementText();
            recycled = recycled || (!recycle_id.isEmpty() && recycle_id == uuid);
        } else if (reader.name() == u"Entry") {
            if (!readEntry(reader, folder, source_folder, recycled, drafts)) return false;
        } else if (reader.name() == u"Group") {
            if (!readGroup(reader, folder, source_folder, depth + 1, recycle_id, recycled, drafts))
                return false;
        } else reader.skipCurrentElement();
    }
    return !reader.hasError();
}

struct BinaryCache {
    QHash<QString, QByteArray> binaries;
    QHash<QString, QByteArray> icons;
    ~BinaryCache() {
        for (auto &bytes : binaries) wipe(bytes);
        for (auto &bytes : icons) wipe(bytes);
    }
};

inline void readIcons(QXmlStreamReader &reader, BinaryCache &cache) {
    while (reader.readNextStartElement()) {
        if (reader.name() != u"Icon") {
            reader.skipCurrentElement();
            continue;
        }
        QString id;
        QByteArray data;
        while (reader.readNextStartElement()) {
            if (reader.name() == u"UUID") id = reader.readElementText();
            else if (reader.name() == u"Data") {
                const auto encoded = reader.readElementText();
                if (encoded.size() <= 1024 * 1024)
                    data = QByteArray::fromBase64(encoded.toLatin1(),
                                                  QByteArray::AbortOnBase64DecodingErrors);
            } else reader.skipCurrentElement();
        }
        if (!id.isEmpty() && !data.isEmpty() && cache.icons.size() < 8192)
            cache.icons.insert(id, std::move(data));
        else wipe(data);
    }
}

inline void readBinaries(QXmlStreamReader &reader, BinaryCache &cache) {
    while (reader.readNextStartElement()) {
        if (reader.name() != u"Binary") {
            reader.skipCurrentElement();
            continue;
        }
        const QString id = reader.attributes().value("ID").toString();
        const bool compressed = reader.attributes().value("Compressed").compare(
            u"true", Qt::CaseInsensitive) == 0;
        const auto encoded = reader.readElementText();
        if (id.isEmpty() || compressed || cache.binaries.size() >= 8192) continue;
        const auto decoded = QByteArray::fromBase64Encoding(encoded.toLatin1(),
                                                            QByteArray::AbortOnBase64DecodingErrors);
        if (decoded) cache.binaries.insert(id, decoded.decoded);
    }
}

inline QString decode(QByteArrayView bytes, exchange::Drafts &drafts, BinaryCache *resources = nullptr) {
    QXmlStreamReader reader(bytes);
    reader.setEntityExpansionLimit(1024);
    while (!reader.atEnd() && !reader.isStartElement()) {
        if (reader.readNext() == QXmlStreamReader::DTD)
            return "The KeePass export contains a document type declaration.";
    }
    if (reader.name() != u"KeePassFile") return "KeePassXC returned an invalid document.";
    QString recycle_id;
    bool has_root = false;
    while (reader.readNextStartElement()) {
        if (reader.name() == u"Meta") {
            while (reader.readNextStartElement()) {
                if (reader.name() == u"RecycleBinUUID") recycle_id = reader.readElementText();
                else if (resources && reader.name() == u"CustomIcons") readIcons(reader, *resources);
                else if (resources && reader.name() == u"Binaries") readBinaries(reader, *resources);
                else reader.skipCurrentElement();
            }
        } else if (reader.name() == u"Root") {
            has_root = true;
            while (reader.readNextStartElement()) {
                if (reader.name() == u"Group") {
                    if (!readGroup(reader, {}, {}, 0, recycle_id, false, drafts))
                        return "The KeePass contents exceed the entry or nesting limits, or are invalid.";
                } else reader.skipCurrentElement();
            }
        } else reader.skipCurrentElement();
    }
    while (!reader.atEnd()) reader.readNext();
    return has_root && !reader.hasError() ? QString{} : "The KeePass export is incomplete.";
}

inline bool importBinary(const QString &program, const QString &input, const QString &output,
                         const QByteArray &password, const QString &keyfile,
                         const QString &hardware, const QString &entry, const QString &name,
                         QByteArray &result, int deadline_ms) {
    QProcess process;
    QProcess::UnixProcessParameters limits;
    limits.flags = QProcess::UnixProcessFlag::CloseFileDescriptors;
    limits.lowestFileDescriptorToClose = 3;
    process.setUnixProcessParameters(limits);
    process.setChildProcessModifier([&process] { constrain(process); });
    QStringList args{"attachment-export", "--quiet"};
    if (password.isEmpty()) args += "--no-password";
    if (!keyfile.isEmpty())
        args += QStringList{"--key-file", QFileInfo(keyfile).absoluteFilePath()};
    if (!hardware.isEmpty()) args += QStringList{"--yubikey", hardware};
    args += QStringList{"--", input, entry, name, output};
    process.setStandardOutputFile(QProcess::nullDevice());
    process.setStandardErrorFile(QProcess::nullDevice());
    process.start(program, args);
    if (!process.waitForStarted(3000)) return false;
    if (!password.isEmpty()) {
        QByteArray line = password + char(10);
        const bool written = process.write(line) == line.size();
        wipe(line);
        if (!written) {
            process.kill();
            process.waitForFinished(3000);
            return false;
        }
    }
    process.closeWriteChannel();
    if (!process.waitForFinished(deadline_ms)) {
        process.kill();
        process.waitForFinished(3000);
        return false;
    }
    if (process.exitCode() != 0 || process.exitStatus() != QProcess::NormalExit) return false;
    QFile file(output);
    if (!file.open(QIODevice::ReadWrite) || file.size() > exchange::maxBytes) return false;
    result = file.readAll();
    const bool complete = file.error() == QFileDevice::NoError && result.size() == file.size();
    if (file.seek(0)) {
        const std::array<char, 16384> zero{};
        auto remaining = file.size();
        while (remaining > 0) {
            const auto written = file.write(zero.data(), std::min(remaining, qint64(zero.size())));
            if (written <= 0) break;
            remaining -= written;
        }
        file.flush();
    }
    file.close();
    file.remove();
    return complete;
}

inline size_t materialize(
    const QString &program, const QByteArray &database, const QByteArray &password,
    const QString &keyfile, const QString &hardware, BinaryCache &cache, exchange::Drafts &drafts
) {
    QTemporaryDir staging("/dev/shm/solune-kdbx-assets-XXXXXX");
    QString input, output;
    QHash<QString, int> paths;
    for (const auto &draft : drafts)
        if (!draft.source_path.isEmpty()) ++paths[draft.source_path];
    QElapsedTimer clock;
    clock.start();
    size_t unavailable = 0;
    qsizetype total = 0;
    for (auto &draft : drafts) {
        if (!draft.custom_icon.isEmpty()) {
            const auto icon = cache.icons.constFind(draft.custom_icon);
            if (icon != cache.icons.cend() && icon->size() <= exchange::maxBytes - total) {
                draft.resources.emplace_back("keepass-icon.png", *icon);
                total += icon->size();
            } else ++unavailable;
        }
        for (const auto &[name, reference] : draft.references) {
            auto bytes = cache.binaries.constFind(reference);
            if (bytes == cache.binaries.cend() && total < exchange::maxBytes &&
                paths.value(draft.source_path) == 1 &&
                staging.isValid() && clock.elapsed() < 120000 && hardware.isEmpty()) {
                if (input.isEmpty()) {
                    input = staging.filePath("input.kdbx");
                    output = staging.filePath("attachment");
                    const auto encoded = QFile::encodeName(input);
                    if (solune_exchange_write(encoded.constData(), span(database))) input.clear();
                }
                if (!input.isEmpty()) {
                    QFile::remove(output);
                    QByteArray pulled;
                    const int remaining = std::max(1, int(120000 - clock.elapsed()));
                    if (importBinary(program, input, output, password, keyfile, hardware,
                                     draft.source_path, name, pulled, remaining) &&
                        pulled.size() <= exchange::maxBytes - total) {
                        const auto lookup = reference.isEmpty() ?
                            draft.source_path + QChar::Null + name : reference;
                        cache.binaries.insert(lookup, std::move(pulled));
                        bytes = cache.binaries.constFind(lookup);
                    } else wipe(pulled);
                }
            }
            const QByteArray filename = name.toUtf8();
            if (bytes == cache.binaries.cend() || bytes->size() > exchange::maxBytes - total ||
                filename == "." || filename == ".." || filename.contains(char(47)) ||
                filename.contains(char(92)) || filename.contains(char(10)) ||
                filename.contains(char(13)) || filename.contains(char(0)) || filename.size() > 1024) {
                ++unavailable;
                continue;
            }
            draft.resources.emplace_back(filename, *bytes);
            total += bytes->size();
        }
    }
    return unavailable;
}

inline const char *commit(SoluneSession *session, const exchange::Drafts &drafts,
                          const QByteArray &title, const QByteArray &xml, const QByteArray &database) {
    std::vector<SoluneEntry> entries;
    std::vector<SoluneImportResource> resources;
    std::vector<SoluneImportRevision> revisions;
    entries.reserve(drafts.size());
    for (const auto &draft : drafts) {
        const auto row = entries.size();
        entries.push_back(draft.view());
        for (const auto &resource : draft.resources)
            resources.push_back({row, span(resource.name), span(resource.data), resource.kind});
        for (const auto &revision : draft.revisions) revisions.push_back({row, revision.view()});
    }
    const SoluneImportDetails details{resources.data(), resources.size(),
                                     revisions.data(), revisions.size()};
    return solune_import_kdbx(session, entries.data(), entries.size(), span(title), span(xml),
                             span(database), &details);
}

struct ExportGroup {
    QString name;
    QString uuid;
    std::vector<size_t> children;
    std::vector<uint64_t> entries;
};

inline QString uuid() {
    return QString::fromLatin1(QUuid::createUuid().toRfc4122().toBase64());
}

inline void stringField(QXmlStreamWriter &xml, const QString &name, SoluneBytes value,
                        bool secret = false) {
    xml.writeStartElement("String");
    xml.writeTextElement("Key", name);
    xml.writeStartElement("Value");
    if (secret) xml.writeAttribute("ProtectInMemory", "True");
    xml.writeCharacters(text(value));
    xml.writeEndElement();
    xml.writeEndElement();
}

inline void writeEntry(QXmlStreamWriter &xml, const SoluneEntry &entry, const QString &entry_uuid,
                       const QList<int> &attachments, SoluneSession *session,
                       const QList<size_t> &revisions, const QList<size_t> &custom,
                       const QString &icon, bool live) {
    xml.writeStartElement("Entry");
    xml.writeTextElement("UUID", entry_uuid);
    xml.writeTextElement("IconID", "0");
    if (!icon.isEmpty()) xml.writeTextElement("CustomIconUUID", icon);
    xml.writeTextElement("Tags", text(entry.fields[Tags]));
    xml.writeStartElement("Times");
    const auto timestamp = [](qint64 seconds) {
        return QDateTime::fromSecsSinceEpoch(seconds).toUTC().toString(Qt::ISODate);
    };
    xml.writeTextElement("CreationTime", timestamp(entry.created));
    xml.writeTextElement("LastModificationTime", timestamp(entry.modified));
    xml.writeTextElement("LastAccessTime", timestamp(entry.accessed));
    xml.writeTextElement("ExpiryTime", timestamp(entry.expiration));
    xml.writeTextElement("Expires", entry.expiration ? "True" : "False");
    xml.writeEndElement();
    stringField(xml, "Title", entry.fields[Title]);
    stringField(xml, "UserName", entry.fields[Account]);
    stringField(xml, "URL", entry.fields[Target]);
    stringField(xml, "Password", entry.fields[Secret], true);
    stringField(xml, "Notes", entry.fields[Notes], true);
    stringField(xml, "Solune public data", entry.fields[PublicData]);
    stringField(xml, "Solune auxiliary", entry.fields[Auxiliary], true);
    const auto kind = QByteArray::number(entry.kind);
    const auto status = QByteArray::number(entry.status);
    const auto favorite = QByteArray::number(entry.favorite);
    stringField(xml, "Solune type", span(kind));
    stringField(xml, "Solune state", span(status));
    stringField(xml, "Solune favorite", span(favorite));
    QSet<QString> names{"Title", "UserName", "URL", "Password", "Notes", "Solune auxiliary",
                        "Solune public data", "Solune type", "Solune state", "Solune favorite"};
    for (const auto index : custom) {
        SoluneBytes field{}, value{};
        uint64_t owner{};
        bool protected_value{};
        if (!solune_custom_at(session, index, &owner, &field, &value, &protected_value, true) ||
            owner != entry.id) continue;
        auto name = text(field);
        while (names.contains(name)) name += QString(" [%1]").arg(index);
        names.insert(name);
        stringField(xml, name, value, protected_value);
    }
    for (const int binary : attachments) {
        SoluneBytes name{}, data{};
        uint64_t owner{};
        if (!solune_attachment_data(session, size_t(binary), &owner, &name, &data)) continue;
        xml.writeStartElement("Binary");
        xml.writeTextElement("Key", text(name));
        xml.writeEmptyElement("Value");
        xml.writeAttribute("Ref", QString::number(binary));
        xml.writeEndElement();
    }
    if (live) {
        xml.writeStartElement("History");
        for (const auto index : revisions) {
            SoluneEntry prior{};
            if (solune_history_at(session, entry.id, index, &prior, true))
                writeEntry(xml, prior, entry_uuid, {}, session, {}, {}, {}, false);
        }
        xml.writeEndElement();
    }
    xml.writeEndElement();
}

inline void writeGroup(QXmlStreamWriter &xml, SoluneSession *session,
                       const std::vector<ExportGroup> &groups, size_t index,
                       const QMultiHash<uint64_t, int> &attachments,
                       const QMultiHash<uint64_t, size_t> &revisions,
                       const QMultiHash<uint64_t, size_t> &custom,
                       const QHash<uint64_t, QString> &icons) {
    const auto &group = groups[index];
    xml.writeStartElement("Group");
    xml.writeTextElement("UUID", group.uuid);
    xml.writeTextElement("Name", group.name);
    for (const uint64_t id : group.entries) {
        SoluneEntry entry{};
        if (!solune_get(session, id, &entry)) continue;
        auto history = revisions.values(id);
        std::sort(history.begin(), history.end());
        writeEntry(xml, entry, uuid(), attachments.values(id), session, history, custom.values(id),
                   icons.value(id), true);
    }
    for (const auto child : group.children)
        writeGroup(xml, session, groups, child, attachments, revisions, custom, icons);
    xml.writeEndElement();
}

inline QString encode(SoluneSession *session, QByteArray &result) {
    std::vector<ExportGroup> groups{{"Solune", uuid(), {}, {}}};
    QHash<QString, size_t> group_names;
    QString deleted_uuid;
    for (size_t index = 0; index < solune_count(session); ++index) {
        SoluneEntry entry{};
        if (!solune_at(session, index, &entry)) continue;
        size_t parent = 0;
        QStringList parts;
        if (entry.status == 1) parts += "Archive";
        if (entry.status == 2) parts += "Recycle bin";
        const auto folder = text(entry.fields[Folder]);
        if (!folder.isEmpty()) parts += folder.split(QChar(47));
        QString path = QString::number(entry.status);
        for (const auto &part : parts) {
            path += QChar(47) + part;
            if (!group_names.contains(path)) {
                const auto child = groups.size();
                groups[parent].children.push_back(child);
                groups.push_back({part, uuid(), {}, {}});
                group_names.insert(path, child);
                if (entry.status == 2 && parent == 0) deleted_uuid = groups[child].uuid;
            }
            parent = group_names.value(path);
        }
        groups[parent].entries.push_back(entry.id);
    }
    QXmlStreamWriter xml(&result);
    QMultiHash<uint64_t, int> attachments;
    QMultiHash<uint64_t, size_t> revisions;
    QMultiHash<uint64_t, size_t> custom;
    QHash<uint64_t, QString> icons;
    // History is capped at ten revisions per item, but ordered separately in the payload.
    const size_t history_count = solune_history_count(session);
    for (size_t index = 0; index < history_count; ++index) {
        uint64_t owner = 0;
        if (solune_history_owner(session, index, &owner)) revisions.insert(owner, index);
    }
    for (size_t index = 0; index < solune_custom_count(session); ++index) {
        uint64_t owner{};
        SoluneBytes name{}, value{};
        bool sensitive{};
        if (solune_custom_at(session, index, &owner, &name, &value, &sensitive, false))
            custom.insert(owner, index);
    }
    xml.writeStartDocument();
    xml.writeStartElement("KeePassFile");
    xml.writeStartElement("Meta");
    xml.writeTextElement("Generator", "Solune");
    xml.writeTextElement("DatabaseName", "Solune export");
    if (!deleted_uuid.isEmpty()) {
        xml.writeTextElement("RecycleBinEnabled", "True");
        xml.writeTextElement("RecycleBinUUID", deleted_uuid);
    }
    xml.writeStartElement("CustomIcons");
    for (size_t index = 0; index < solune_attachment_count(session); ++index) {
        SoluneBytes name{}, data{};
        uint64_t owner{};
        if (!solune_attachment_data(session, index, &owner, &name, &data) ||
            text(name) != "keepass-icon.png" || !data.length || data.length > 1024 * 1024 ||
            result.size() >= exchange::maxBytes || icons.contains(owner)) continue;
        const auto icon_id = uuid();
        icons.insert(owner, icon_id);
        xml.writeStartElement("Icon");
        xml.writeTextElement("UUID", icon_id);
        const auto encoded = QByteArray::fromRawData(reinterpret_cast<const char *>(data.pointer),
                                                     qsizetype(data.length)).toBase64();
        xml.writeTextElement("Data", QString::fromLatin1(encoded));
        xml.writeEndElement();
    }
    xml.writeEndElement();
    xml.writeStartElement("Binaries");
    for (size_t index = 0; index < solune_attachment_count(session); ++index) {
        SoluneBytes name{}, data{};
        uint64_t owner{};
        if (!solune_attachment_data(session, index, &owner, &name, &data)) continue;
        if (result.size() >= exchange::maxBytes ||
            data.length > size_t(exchange::maxBytes - result.size()) * 3 / 4)
            return "The export exceeds the 32 MiB interchange limit.";
        auto binary = QByteArray::fromRawData(reinterpret_cast<const char *>(data.pointer),
                                              qsizetype(data.length)).toBase64();
        xml.writeStartElement("Binary");
        xml.writeAttribute("ID", QString::number(index));
        xml.writeAttribute("Compressed", "False");
        xml.writeCharacters(QString::fromLatin1(binary));
        xml.writeEndElement();
        wipe(binary);
        attachments.insert(owner, int(index));
    }
    xml.writeEndElement();
    xml.writeEndElement();
    xml.writeStartElement("Root");
    writeGroup(xml, session, groups, 0, attachments, revisions, custom, icons);
    xml.writeEndElement();
    xml.writeEndElement();
    xml.writeEndDocument();
    if (result.size() > exchange::maxBytes) return "The export exceeds the 32 MiB interchange limit.";
    return xml.hasError() ? "A credential contains data that cannot be encoded in KeePass XML." :
                             QString{};
}

inline QString seal(const QString &program, QByteArrayView xml, QByteArray password,
                    const QString &keyfile, const QString &destination) {
    QTemporaryDir staging("/dev/shm/solune-kdbx-XXXXXX");
    if (!staging.isValid()) {
        wipe(password);
        return "Could not prepare an isolated KeePass export directory.";
    }
    const auto temporary = staging.filePath("export.kdbx");
    QProcess process;
    InputFile source(xml);
    if (!source.configure(process)) {
        wipe(password);
        return "Could not prepare the KeePass XML descriptor.";
    }
    QStringList arguments{"import", "--quiet"};
    if (!password.isEmpty()) arguments += "--set-password";
    if (!keyfile.isEmpty())
        arguments += QStringList{"--set-key-file", QFileInfo(keyfile).absoluteFilePath()};
    arguments += QStringList{"--", "/proc/self/fd/3", temporary};
    process.setStandardOutputFile(QProcess::nullDevice());
    process.setStandardErrorFile(QProcess::nullDevice());
    process.start(program, arguments);
    if (!process.waitForStarted(3000)) {
        wipe(password);
        return "Could not start keepassxc-cli.";
    }
    if (!password.isEmpty()) {
        QByteArray line = password + char(10) + password + char(10);
        const bool written = process.write(line) == line.size();
        wipe(line);
        if (!written) {
            wipe(password);
            process.kill();
            process.waitForFinished(3000);
            return "Could not send the export password to KeePassXC.";
        }
    }
    wipe(password);
    process.closeWriteChannel();
    if (!process.waitForFinished(120000)) {
        process.kill();
        process.waitForFinished(3000);
        return "KeePassXC did not finish the export.";
    }
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0)
        return "KeePassXC could not create the encrypted KDBX export.";
    const auto path = QFile::encodeName(temporary);
    SoluneBytes encrypted{};
    if (const char *error = solune_exchange_read(path.constData(), &encrypted))
        return friendlyError(error);
    const auto output = QFile::encodeName(destination);
    const char *error = solune_exchange_write(output.constData(), encrypted);
    solune_exchange_free(encrypted);
    return error ? friendlyError(error) : QString{};
}

} // namespace keepass
