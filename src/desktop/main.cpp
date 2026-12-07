#include "core.h"
#include <QtWidgets>
#include <QClipboard>
#include <QDesktopServices>
#include <QImageReader>
#include <QMimeData>
#include <QPointer>
#include <QStringBuilder>
#include <QXmlStreamReader>
#include <QXmlStreamWriter>
#include <QtEndian>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

constexpr int idRole = Qt::UserRole + 1;
constexpr int entryFilterRole = Qt::UserRole + 3;
constexpr int folderRole = Qt::UserRole + 4;

struct Type {
    const char *name, *symbol, *account, *target, *publicData, *secret, *auxiliary;
};

constexpr std::array<Type, 16> types{{
    {"Website", "◎", "Username", "Website URL", "", "Password", ""},
    {"Email", "@", "Email address", "Mail server", "", "Password", ""},
    {"SSH identity", "⌘", "SSH username", "Host and port", "Public key or fingerprint", "Private key", "Key passphrase"},
    {"OpenPGP identity", "◇", "User ID", "Primary fingerprint", "Public certificate", "Secret key", "Key passphrase"},
    {"Signing identity", "✦", "Algorithm", "Public-key fingerprint", "Public key", "Private key", "Key passphrase"},
    {"TOTP authenticator", "◷", "Account", "Issuer", "", "Base32 seed", "Algorithm · digits · period"},
    {"HOTP authenticator", "#", "Account", "Issuer", "", "Base32 seed", "Counter · algorithm · digits"},
    {"API key", "{ }", "Account", "Endpoint", "Key identifier", "API secret", ""},
    {"Access token", "→", "Account", "Service", "Scope", "Token", "Refresh token"},
    {"Recovery codes", "≋", "Account", "Service", "", "Recovery codes", ""},
    {"Secure note", "▤", "", "", "", "Note", ""},
    {"Certificate", "◈", "Public-key algorithm", "Public-key fingerprint", "Certificate", "Private key", "Key passphrase"},
    {"Symmetric key", "∿", "Key name", "Algorithm", "Key identifier", "Key material", ""},
    {"Wi-Fi", "⌁", "Identity", "Network name (SSID)", "Security type", "Network password", ""},
    {"Database", "▱", "Username", "Host and port", "Database name", "Password", ""},
    {"Custom", "+", "Account", "Service or location", "Public data", "Secret", "Additional secret"}
}};

enum Filter { All, Favorites, Recent, Expiring, Duplicates, Archive, Trash, FolderFilter,
              FirstType = 100 };

QString text(SoluneBytes bytes) {
    return bytes.length ? QString::fromUtf8(reinterpret_cast<const char *>(bytes.pointer),
                                           qsizetype(bytes.length)) : QString{};
}

SoluneBytes span(const QByteArray &bytes) {
    return {reinterpret_cast<const unsigned char *>(bytes.constData()), size_t(bytes.size())};
}

void wipe(QByteArray &bytes) {
    if (!bytes.isEmpty())
        solune_wipe(reinterpret_cast<unsigned char *>(bytes.data()), size_t(bytes.size()));
    bytes.clear();
}

const char *optionalPath(const QByteArray &path) {
    return path.isEmpty() ? nullptr : path.constData();
}

QString friendlyError(const char *error) {
    const QByteArray code(error);
    if (code == "AuthenticationFailed")
        return "The password or keyfile did not unlock this vault.";
    if (code == "UnsupportedPayload")
        return "This .sol envelope contains a file payload. Open it with the Solune command line.";
    if (code == "VaultChanged")
        return "The file changed outside this window. Save an encrypted copy before reopening it.";
    if (code == "VaultBusy") return "Another Solune window is saving a vault in this folder.";
    if (code == "InvalidFactors") return "Enter a password or choose a nonempty keyfile.";
    if (code == "HardwareRequired") return "This vault requires its enrolled YubiKey.";
    if (code == "HardwareChallengeChanged")
        return "The YubiKey challenge changed. Reopen the vault and try again.";
    if (code == "RequiredTitle") return "Enter a title for this entry.";
    if (code == "InvalidFolder") return "Enter folder names separated by a single slash.";
    if (code == "PathAlreadyExists") return "Choose a new filename. That file already exists.";
    if (code == "OutputDirectorySyncFailed")
        return "The file was published, but the folder could not be synchronized.";
    if (code == "InvalidOtpSeed") return "Enter the authenticator seed in Base32.";
    if (code == "InvalidOtpCounter") return "Enter a nonnegative decimal counter.";
    return QString::fromLatin1(error);
}

QString iconPath() {
    return QApplication::applicationDirPath() +
           "/../share/icons/hicolor/256x256/apps/org.solune.Solune.png";
}

QLabel *label(const QString &name, const QString &style = {}) {
    auto *widget = new QLabel(name);
    widget->setTextFormat(Qt::PlainText);
    if (!style.isEmpty()) widget->setObjectName(style);
    return widget;
}

void rejectError(QWidget *parent, const QString &title, const char *error) {
    QMessageBox::warning(parent, title, friendlyError(error));
}

#include "exchange.h"
#include "keepass.h"
#include "openpgp.h"
#include "ssh.h"
#include "hardware.h"

class FactorsDialog : public QDialog {
public:
    FactorsDialog(QWidget *parent, const QString &heading, const QString &file,
                  bool setting, SoluneCost cost, bool kdbx = false, bool kdbx_export = false,
                  bool native_token = false, const SoluneHardwareSpec *enrolled = nullptr)
                  : QDialog(parent), setting_(setting) {
        setWindowTitle(heading);
        setMinimumWidth(475);
        auto *layout = new QVBoxLayout(this);
        layout->addWidget(label(heading, "Heading"));
        layout->addWidget(label(QFileInfo(file).fileName(), "Muted"));
        auto *form = new QFormLayout;
        password_ = new QLineEdit;
        password_->setEchoMode(QLineEdit::Password);
        password_->setMaxLength(4096);
        password_->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhSensitiveData |
                                       Qt::ImhNoPredictiveText);
        form->addRow("&Password", password_);
        if (setting) {
            confirm_ = new QLineEdit;
            confirm_->setEchoMode(QLineEdit::Password);
            confirm_->setMaxLength(4096);
            confirm_->setInputMethodHints(password_->inputMethodHints());
            form->addRow("&Confirm", confirm_);
        }
        path_ = new QLineEdit;
        path_->setPlaceholderText("Optional keyfile");
        auto *browse = new QPushButton("Browse…");
        auto *row = new QHBoxLayout;
        row->addWidget(path_, 1);
        row->addWidget(browse);
        connect(browse, &QPushButton::clicked, this, [this] {
            const QString name = QFileDialog::getOpenFileName(this, "Choose keyfile");
            if (!name.isEmpty()) path_->setText(name);
        });
        form->addRow("&Keyfile", row);
        if (kdbx && !kdbx_export) {
            hardware_ = new QLineEdit;
            hardware_->setPlaceholderText("Optional slot[:serial]");
            hardware_->setValidator(new QRegularExpressionValidator(
                QRegularExpression("[12](:[0-9]{1,16})?"), hardware_));
            form->addRow("YubiKey", hardware_);
        }
        if (native_token) {
            token_ = new QCheckBox("Use YubiKey challenge-response");
            slot_ = new QComboBox;
            slot_->addItem("Slot 1", 1);
            slot_->addItem("Slot 2", 2);
            slot_->setCurrentIndex(enrolled ? int(enrolled->slot) - 1 : 1);
            token_->setChecked(enrolled != nullptr);
            auto *help = label("Use one connected YubiKey configured for HMAC-SHA1. Touch it if "
                               "the slot requires touch.", "Muted");
            help->setWordWrap(true);
            help->setVisible(token_->isChecked());
            slot_->setVisible(token_->isChecked());
            connect(token_, &QCheckBox::toggled, help, &QWidget::setVisible);
            connect(token_, &QCheckBox::toggled, slot_, &QWidget::setVisible);
            if (!setting && enrolled) {
                token_->setEnabled(false);
                slot_->setEnabled(false);
                native_mask_ = enrolled->flags;
                form->setRowVisible(password_, native_mask_ & 1);
                form->setRowVisible(row, native_mask_ & 2);
            }
            form->addRow(token_);
            form->addRow(slot_);
            form->addRow(help);
        }
        if (setting && !kdbx_export) {
            memory_ = spin(19, 256, int(cost.memory_kib / 1024));
            iterations_ = spin(2, 8, int(cost.iterations));
            lanes_ = spin(1, 8, int(cost.lanes));
            memory_->setSuffix(" MiB");
            auto *limits = new QHBoxLayout;
            limits->addWidget(memory_);
            limits->addWidget(label("passes", "Muted"));
            limits->addWidget(iterations_);
            limits->addWidget(label("lanes", "Muted"));
            limits->addWidget(lanes_);
            form->addRow("Argon2id", limits);
        }
        if (setting) {
            auto *generate = new QPushButton("Generate keyfile…");
            connect(generate, &QPushButton::clicked, this, [this] {
                const QString name = QFileDialog::getSaveFileName(this, "Generate keyfile");
                if (name.isEmpty()) return;
                auto path = QFile::encodeName(name);
                if (const char *error = solune_keyfile(path.constData()))
                    return rejectError(this, "Could not generate keyfile", error);
                path_->setText(name);
            });
            form->addRow({}, generate);
        }
        layout->addLayout(form);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        buttons->button(QDialogButtonBox::Ok)->setText(setting ? "Continue" : "Unlock");
        connect(buttons, &QDialogButtonBox::accepted, this, [this] {
            if (setting_ && password_->text() != confirm_->text()) {
                QMessageBox::warning(this, "Passwords differ", "Enter the same password twice.");
                return;
            }
            if (password_->text().isEmpty() && path_->text().isEmpty() &&
                (!hardware_ || hardware_->text().isEmpty()) && !usesToken()) {
                rejectError(this, "Credentials required", "InvalidFactors");
                return;
            }
            if (!setting_ && usesToken() &&
                (((native_mask_ & 1) && password_->text().isEmpty()) ||
                 ((native_mask_ & 2) && path_->text().isEmpty()))) {
                rejectError(this, "Additional factors required", "InvalidFactors");
                return;
            }
            if (setting_ && usesToken() && QMessageBox::question(this, "YubiKey recovery",
                "Losing this device can permanently lock the vault. Keep a compatible spare "
                "programmed with the same slot secret, or keep an independently protected "
                "recovery copy. Backups using this vault's factors also require the YubiKey.")
                != QMessageBox::Yes) return;
            accept();
        });
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        layout->addWidget(buttons);
        password_->setFocus();
    }

    QByteArray takePassword() {
        QByteArray result = password_->text().toUtf8();
        password_->clear();
        if (confirm_) confirm_->clear();
        return result;
    }

    QByteArray keyfile() const { return QFile::encodeName(path_->text()); }
    QString keyfilePath() const { return path_->text(); }
    QString hardware() const { return hardware_ ? hardware_->text() : QString{}; }
    bool usesToken() const { return token_ && token_->isChecked(); }
    uint8_t tokenSlot() const { return slot_ ? uint8_t(slot_->currentData().toInt()) : 0; }
    SoluneCost cost() const {
        if (!memory_) return {65536, 3, 1};
        return {uint32_t(memory_->value() * 1024), uint32_t(iterations_->value()),
                uint32_t(lanes_->value())};
    }

private:
    QLineEdit *password_{}, *confirm_{}, *path_{};
    QLineEdit *hardware_{};
    QCheckBox *token_{};
    QComboBox *slot_{};
    uint8_t native_mask_{};
    QSpinBox *memory_{}, *iterations_{}, *lanes_{};
    bool setting_;

    QSpinBox *spin(int min, int max, int value) {
        auto *result = new QSpinBox;
        result->setRange(min, max);
        result->setValue(value);
        return result;
    }
};

class Clipboard : public QObject {
    class Offer : public QMimeData {
    public:
        explicit Offer(const QString &value) : bytes_(value.toUtf8()) {}
        ~Offer() override { expire(); }

        QStringList formats() const override {
            return expired_ ? QStringList{} :
                QStringList{"text/plain", "text/plain;charset=utf-8"};
        }

        void expire() {
            expired_ = true;
            wipe(bytes_);
        }

    protected:
        QVariant retrieveData(const QString &format, QMetaType requested) const override {
            if (expired_ || (format != "text/plain" && format != "text/plain;charset=utf-8"))
                return {};
            if (requested == QMetaType::fromType<QString>()) return QString::fromUtf8(bytes_);
            return QByteArray(bytes_.constData(), bytes_.size());
        }

    private:
        QByteArray bytes_;
        bool expired_ = false;
    };

public:
    explicit Clipboard(QObject *parent) : QObject(parent) {
        timer_.setSingleShot(true);
        connect(&timer_, &QTimer::timeout, this, [this] { clear(); });
    }

    ~Clipboard() override { clear(); }

    void copy(const QString &value, int seconds) {
        auto *data = new Offer(value);
        owned_ = data;
        QApplication::clipboard()->setMimeData(data, QClipboard::Clipboard);
        timer_.start(seconds * 1000);
    }

    void clear() {
        timer_.stop();
        if (!owned_) return;
        const QMimeData *current = QApplication::clipboard()->mimeData(QClipboard::Clipboard);
        if (!owned_) return;
        const bool active = current == owned_.data();
        owned_->expire();
        if (active)
            QApplication::clipboard()->clear(QClipboard::Clipboard);
        owned_.clear();
    }

private:
    QTimer timer_;
    QPointer<Offer> owned_;
};

struct CatalogRow {
    QString title, search, folder;
    QIcon icon;
    uint64_t id;
    int64_t accessed, expires;
    uint8_t kind, status;
    bool favorite, duplicate = false;
};

class CatalogModel : public QAbstractTableModel {
public:
    using QAbstractTableModel::QAbstractTableModel;

    int rowCount(const QModelIndex &parent = {}) const override {
        return parent.isValid() ? 0 : int(rows_.size());
    }

    int columnCount(const QModelIndex &parent = {}) const override {
        return parent.isValid() ? 0 : 2;
    }

    QVariant headerData(int section, Qt::Orientation orientation, int role) const override {
        if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
        return section == 0 ? QStringLiteral("Credential") : QStringLiteral("Type");
    }

    QVariant data(const QModelIndex &index, int role) const override {
        if (!index.isValid()) return {};
        const auto &row = at(index.row());
        if (role == idRole && index.column() == 0) return qulonglong(row.id);
        if (role == Qt::DecorationRole && index.column() == 0) return row.icon;
        if (role != Qt::DisplayRole) return {};
        if (index.column() == 0) return row.title;
        return typeLabel(row);
    }

    static const QString &typeLabel(const CatalogRow &row) {
        static const auto labels = [] {
            std::array<std::array<QString, 2>, types.size()> result;
            for (size_t kind = 0; kind < types.size(); ++kind) {
                result[kind][0] = QString::fromLatin1(types[kind].name);
                result[kind][1] = result[kind][0] + QStringLiteral("  ★");
            }
            return result;
        }();
        return labels[row.kind][row.favorite];
    }

    const CatalogRow &at(int row) const { return rows_[size_t(row)]; }

    QModelIndex find(uint64_t id) const {
        const auto found = std::lower_bound(rows_.begin(), rows_.end(), id,
            [](const CatalogRow &row, uint64_t value) { return row.id < value; });
        return found != rows_.end() && found->id == id
            ? index(int(found - rows_.begin()), 0) : QModelIndex{};
    }

    void replace(std::vector<CatalogRow> rows) {
        beginResetModel();
        rows_.swap(rows);
        endResetModel();
    }

private:
    std::vector<CatalogRow> rows_;
};

class EntryFilter : public QSortFilterProxyModel {
public:
    QStringList terms;
    QString folder;
    int filter = All;

    void refresh() {
        beginFilterChange();
        now = QDateTime::currentSecsSinceEpoch();
        endFilterChange(Direction::Rows);
    }

    void updateTime() { now = QDateTime::currentSecsSinceEpoch(); }

protected:
    bool filterAcceptsRow(int index, const QModelIndex &) const override {
        const auto &row = catalog().at(index);
        if (filter == Archive || filter == Trash) {
            if (row.status != (filter == Archive ? 1 : 2)) return false;
        } else if (row.status != 0) return false;

        if (filter == Favorites && !row.favorite) return false;
        if (filter == Recent && row.accessed < now - 30 * 86400) return false;
        if (filter == Expiring && (row.expires == 0 || row.expires > now + 30 * 86400)) return false;
        if (filter == Duplicates && !row.duplicate) return false;
        if (filter >= FirstType && filter - FirstType != row.kind) return false;
        if (filter == FolderFilter && row.folder != folder &&
            (row.folder.size() <= folder.size() || !row.folder.startsWith(folder) ||
             row.folder.at(folder.size()) != QChar(47))) return false;
        for (const auto &word : terms) {
            if (!row.search.contains(word)) return false;
        }
        return true;
    }

    bool lessThan(const QModelIndex &left, const QModelIndex &right) const override {
        const auto &first = catalog().at(left.row());
        const auto &second = catalog().at(right.row());
        const bool title = left.column() == 0;
        return QString::compare(title ? first.title : CatalogModel::typeLabel(first),
                                title ? second.title : CatalogModel::typeLabel(second),
                                Qt::CaseInsensitive) < 0;
    }

private:
    int64_t now = 0;
    const CatalogModel &catalog() const { return *static_cast<const CatalogModel *>(sourceModel()); }
};

class EntryDialog : public QDialog {
public:
    EntryDialog(QWidget *parent, SoluneSession *session, const SoluneEntry &entry)
        : QDialog(parent), session_(session), entry_(entry) {
        setWindowTitle(entry.id ? "Edit credential" : "New credential");
        setMinimumWidth(540);
        auto *layout = new QVBoxLayout(this);
        layout->addWidget(label(windowTitle(), "Heading"));
        auto *form = new QFormLayout;
        kind_ = new QComboBox;
        for (const auto &item : types) kind_->addItem(item.name);
        kind_->setCurrentIndex(entry.kind);
        form->addRow("&Type", kind_);
        for (int i = Title; i <= Tags; ++i) {
            public_[i] = new QLineEdit(text(entry.fields[i]));
            public_[i]->setMaxLength(i == Folder ? 1024 : 32768);
            names_[i] = label(QString{});
            names_[i]->setBuddy(public_[i]);
            form->addRow(names_[i], public_[i]);
        }
        public_[Folder]->setPlaceholderText("For example, Work/Infrastructure");
        public_[Tags]->setPlaceholderText("Separate tags with commas");
        for (int i = Secret; i <= Notes; ++i) {
            fields_[i-Secret] = new QPushButton(entry.fields[i].length ? "Replace…" : "Set…");
            connect(fields_[i-Secret], &QPushButton::clicked, this, [this, i] { setSecret(i); });
            secret_names_[i-Secret] = label(QString{});
            form->addRow(secret_names_[i-Secret], fields_[i-Secret]);
        }
        auto *generator = new QPushButton("Generate secret…");
        connect(generator, &QPushButton::clicked, this, [this] { generate(); });
        form->addRow({}, generator);
        expires_ = new QCheckBox("Expires");
        date_ = new QDateTimeEdit(QDateTime::currentDateTime().addDays(90));
        date_->setCalendarPopup(true);
        date_->setDisplayFormat("yyyy-MM-dd HH:mm");
        if (entry.expiration > 0) date_->setDateTime(QDateTime::fromSecsSinceEpoch(entry.expiration));
        expires_->setChecked(entry.expiration > 0);
        date_->setEnabled(expires_->isChecked());
        connect(expires_, &QCheckBox::toggled, date_, &QWidget::setEnabled);
        form->addRow(expires_, date_);
        favorite_ = new QCheckBox("Favorite");
        favorite_->setChecked(entry.favorite);
        form->addRow({}, favorite_);
        layout->addLayout(form);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(buttons, &QDialogButtonBox::accepted, this, [this] { commit(); });
        connect(kind_, &QComboBox::currentIndexChanged, this, [this] { updateKind(); });
        updateKind();
        public_[Title]->setFocus();
    }

    ~EntryDialog() override {
        for (auto &draft : drafts_) wipe(draft);
    }

    uint64_t id() const { return id_; }

private:
    SoluneSession *session_;
    SoluneEntry entry_;
    std::array<QLineEdit *, 6> public_{};
    std::array<QLabel *, 6> names_{};
    std::array<QLabel *, 3> secret_names_{};
    std::array<QPushButton *, 3> fields_{};
    std::array<QByteArray, 3> drafts_{};
    std::array<bool, 3> changed_{};
    QComboBox *kind_{};
    QCheckBox *expires_{}, *favorite_{};
    QDateTimeEdit *date_{};
    uint64_t id_{};

    void updateKind() {
        const auto &type = types[size_t(kind_->currentIndex())];
        const std::array<const char *, 6> strings{"&Title", type.account, type.target,
                                                  type.publicData, "&Folder", "Ta&gs"};
        for (int i = Title; i <= Tags; ++i) {
            names_[i]->setText(strings[i]);
            const bool visible = *strings[i] || !public_[i]->text().isEmpty();
            if (!*strings[i] && visible) names_[i]->setText("Additional public data");
            names_[i]->setVisible(visible);
            public_[i]->setVisible(visible);
        }
        const std::array<const char *, 3> secrets{type.secret, type.auxiliary, "Private notes"};
        for (int i = Secret; i <= Notes; ++i) {
            const auto slot = size_t(i - Secret);
            secret_names_[slot]->setText(*secrets[slot] ? secrets[slot] : "Additional secret");
            const bool visible = *secrets[slot] || entry_.fields[i].length || changed_[slot];
            secret_names_[slot]->setVisible(visible);
            fields_[slot]->setVisible(visible);
        }
    }

    void setSecret(int index) {
        const auto slot = size_t(index - Secret);
        const bool counter = index == Auxiliary && (kind_->currentIndex() == 5 || kind_->currentIndex() == 6);
        QDialog dialog(this);
        dialog.setWindowTitle(secret_names_[slot]->text());
        dialog.setMinimumWidth(455);
        auto *layout = new QVBoxLayout(&dialog);
        layout->addWidget(label("Enter replacement value", "Heading"));
        const int kind = kind_->currentIndex();
        const bool multiline = index == Notes || (index == Secret &&
            (kind == 2 || kind == 3 || kind == 4 || kind == 9 || kind == 10 || kind == 11));
        QPlainTextEdit *block = nullptr;
        QLineEdit *line = nullptr;
        if (multiline) {
            block = new QPlainTextEdit;
            block->setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
            block->setUndoRedoEnabled(false);
            block->setContextMenuPolicy(Qt::NoContextMenu);
            block->setPlaceholderText("Leave blank to clear this field");
            block->setAccessibleName(secret_names_[slot]->text());
            layout->addWidget(block);
        } else {
            line = new QLineEdit;
            line->setMaxLength(32768);
            if (!counter) line->setEchoMode(QLineEdit::Password);
            line->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhSensitiveData |
                                      Qt::ImhNoPredictiveText);
            line->setPlaceholderText("Leave blank to clear this field");
            if (counter) line->setText(entry_.fields[index].length ? text(entry_.fields[index]) :
                (kind == 5 ? "SHA1:6:30" : "0:SHA1:6"));
            line->setAccessibleName(secret_names_[slot]->text());
            layout->addWidget(line);
        }
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        if (dialog.exec() != QDialog::Accepted) {
            if (block) block->clear();
            if (line) line->setText({});
            return;
        }
        wipe(drafts_[slot]);
        drafts_[slot] = block ? block->toPlainText().toUtf8() : line->text().toUtf8();
        if (block) block->clear();
        if (line) line->setText({});
        changed_[slot] = true;
        fields_[slot]->setText(drafts_[slot].isEmpty() ? "Cleared · Change…" : "Updated · Change…");
    }

    void generate() {
        QDialog dialog(this);
        dialog.setWindowTitle("Generate secret");
        auto *form = new QFormLayout(&dialog);
        auto *mode = new QComboBox;
        mode->addItems({"Password", "PIN", "Hexadecimal key", "Base64 secret",
                        "Authenticator seed (Base32)", "Recovery codes", "Passphrase"});
        form->addRow("Format", mode);
        auto *length = new QSpinBox;
        length->setRange(1, 4096);
        length->setValue(24);
        auto *characters = new QLineEdit;
        characters->setPlaceholderText("Letters, numbers and symbols");
        auto *exclude = new QLineEdit;
        characters->setMaxLength(95);
        exclude->setMaxLength(95);
        auto *unit = label("Length");
        form->addRow(unit, length);
        form->addRow("Custom alphabet", characters);
        form->addRow("Exclude characters", exclude);
        auto *choose_words = new QPushButton("EFF English · choose another…");
        QString wordlist;
        form->addRow("Wordlist", choose_words);
        connect(choose_words, &QPushButton::clicked, &dialog, [&] {
            const auto path = QFileDialog::getOpenFileName(&dialog, "Choose a wordlist");
            if (path.isEmpty()) return;
            wordlist = path;
            choose_words->setText(QFileInfo(path).fileName());
        });
        auto configure = [&](int format) {
            const int maximum[] = {4096, 4096, 1024, 1024, 1024, 64, 32};
            const int initial[] = {24, 8, 32, 32, 20, 10, 6};
            const char *units[] = {"Characters", "Digits", "Random bytes", "Random bytes",
                                   "Random bytes", "Codes", "Words"};
            length->setRange(format == 6 ? 3 : 1, maximum[format]);
            length->setValue(initial[format]);
            unit->setText(units[format]);
            form->setRowVisible(characters, format == 0);
            form->setRowVisible(exclude, format == 0);
            form->setRowVisible(choose_words, format == 6);
        };
        connect(mode, &QComboBox::currentIndexChanged, &dialog, configure);
        mode->setCurrentIndex(kind_->currentIndex() == 5 || kind_->currentIndex() == 6 ? 4 :
                              kind_->currentIndex() == 9 ? 5 :
                              kind_->currentIndex() == 12 ? 2 : 0);
        configure(mode->currentIndex());
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        buttons->button(QDialogButtonBox::Ok)->setText("Use secret");
        form->addRow(buttons);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, [&, this] {
            const int format = mode->currentIndex();
            QByteArray draft(format == 0 ? length->value() : 4096, Qt::Uninitialized);
            const auto alphabet = characters->text().toUtf8();
            const auto exclusions = exclude->text().toUtf8();
            const auto list = QFile::encodeName(wordlist.isEmpty()
                ? QApplication::applicationDirPath() + "/../share/solune/eff-words.txt"
                : wordlist);
            size_t produced = size_t(draft.size());
            auto *output = reinterpret_cast<unsigned char *>(draft.data());
            const char *error = format == 0
                ? solune_generate(output, produced, span(alphabet), span(exclusions))
                : solune_generate_encoded(output, produced, uint8_t(format - 1),
                                          size_t(length->value()), optionalPath(list), &produced);
            if (error) {
                wipe(draft);
                return rejectError(&dialog, "Could not generate secret", error);
            }
            draft.truncate(qsizetype(produced));
            wipe(drafts_[0]);
            drafts_[0] = std::move(draft);
            changed_[0] = true;
            fields_[0]->setText("Generated · Change…");
            dialog.accept();
        });
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        dialog.exec();
    }

    void commit() {
        std::array<QByteArray, 6> metadata;
        for (int i = Title; i <= Tags; ++i) {
            metadata[i] = public_[i]->text().toUtf8();
            entry_.fields[i] = span(metadata[i]);
        }
        for (int i = Secret; i <= Notes; ++i) {
            if (changed_[i - Secret]) entry_.fields[i] = span(drafts_[i - Secret]);
        }
        entry_.kind = uint8_t(kind_->currentIndex());
        entry_.favorite = uint8_t(favorite_->isChecked());
        entry_.expiration = expires_->isChecked() ? date_->dateTime().toSecsSinceEpoch() : 0;
        if (const char *error = solune_put(session_, &entry_, &id_))
            return rejectError(this, "Could not save credential", error);
        accept();
    }
};

class Window : public QMainWindow {
    friend class DesktopTestAccess;
public:
    Window() : clipboard_(this) {
        setAttribute(Qt::WA_DeleteOnClose);
        setMinimumSize(940, 570);
        resize(1190, 740);
        QSettings settings;
        clipboard_seconds_ = std::clamp(settings.value("clipboardSeconds", 8).toInt(), 1, 300);
        conceal_seconds_ = std::clamp(settings.value("concealSeconds", 15).toInt(), 1, 300);
        lock_minutes_ = std::clamp(settings.value("lockMinutes", 5).toInt(), 1, 120);
        theme_ = settings.value("theme", 0).toInt();
        animations_enabled_ = settings.value("animations", true).toBool();
        const auto font_name = settings.value("font").toString();
        if (!font_name.isEmpty()) setFont(QFont(font_name));
        buildUi();
        style();
        qApp->installEventFilter(this);
        reveal_timer_.setSingleShot(true);
        connect(&reveal_timer_, &QTimer::timeout, this, [this] { conceal(); });
        idle_timer_.setSingleShot(true);
        connect(&idle_timer_, &QTimer::timeout, this, [this] { timeout(); });
        transition_.setDuration(135);
        transition_.setEndValue(1.0);
        transition_.setEasingCurve(QEasingCurve::OutCubic);
        connect(&transition_, &QVariantAnimation::valueChanged, this, [this](const QVariant &value) {
            if (transition_target_) {
                static_cast<QGraphicsOpacityEffect *>(transition_target_->graphicsEffect())
                    ->setOpacity(value.toReal());
            }
        });
        connect(&transition_, &QVariantAnimation::finished, this, [this] { stopTransition(); });
    }

    ~Window() override {
        if (session_) solune_close(session_);
    }

    void openPath(const QString &name, bool create = false) {
        if (name.isEmpty()) return;
        if (!finishEditing()) return;
        const auto target = QFile::encodeName(name);
        SoluneHardwareKey key{};
        bool required = false;
        if (!create) {
            if (const char *error = solune_hardware_probe(target.constData(), &key.spec, &required))
                return rejectError(this, "Could not read vault header", error);
        }
        FactorsDialog dialog(this, create ? "Create vault" : "Unlock vault", name, create,
                             {65536, 3, 1}, false, false, create || required,
                             required ? &key.spec : nullptr);
        if (dialog.exec() != QDialog::Accepted) return;
        auto password = dialog.takePassword();
        auto keyfile = dialog.keyfile();
        SoluneSession *opened = nullptr;
        beginProtectedWork();
        QString hardware_error;
        if (create && dialog.usesToken()) {
            if (const char *error = solune_hardware_new(dialog.tokenSlot(), !password.isEmpty(),
                                                      !keyfile.isEmpty(), &key.spec))
                hardware_error = friendlyError(error);
        }
        if (hardware_error.isEmpty() && dialog.usesToken())
            hardware_error = hardware::response(key);
        const char *error = hardware_error.isEmpty()
            ? solune_open_with_hardware(target.constData(), span(password), optionalPath(keyfile),
                                        dialog.usesToken() ? &key : nullptr,
                                        create, dialog.cost(), &opened)
            : nullptr;
        QApplication::restoreOverrideCursor();
        wipe(password);
        solune_wipe(key.response, sizeof(key.response));
        if (!hardware_error.isEmpty()) {
            QMessageBox::warning(this, "Could not use YubiKey", hardware_error);
            return;
        }
        if (error) return rejectError(this, "Could not open vault", error);
        release();
        path_ = name;
        session_ = opened;
        switchPage();
        rebuild();
        idle_timer_.start(lock_minutes_ * 60000);
        statusBar()->showMessage(solune_pinned(session_) ? "Vault unlocked" :
            "Vault unlocked · authentication pages could not be locked", 6000);
    }

protected:
    void closeEvent(QCloseEvent *event) override {
        if (finishEditing()) {
            release();
            event->accept();
        } else event->ignore();
    }

    bool eventFilter(QObject *object, QEvent *event) override {
        if (event->type() == QEvent::ApplicationPaletteChange && theme_ == 0)
            QTimer::singleShot(0, this, [this] { style(); });
        if (!session_) return false;
        auto *widget = qobject_cast<QWidget *>(object);
        if (!widget) return false;
        auto *parent = widget;
        while (parent && parent != this) parent = parent->parentWidget();
        if (parent != this) return false;
        switch (event->type()) {
        case QEvent::KeyPress:
        case QEvent::MouseButtonPress:
        case QEvent::Wheel:
        case QEvent::TouchBegin:
            idle_timer_.start(lock_minutes_ * 60000);
            if (reveal_timer_.isActive()) reveal_timer_.start(conceal_seconds_ * 1000);
            break;
        default:
            break;
        }
        return false;
    }

private:
    SoluneSession *session_ = nullptr;
    QString path_;
    QStackedWidget *stack_{};
    QWidget *working_{};
    QLabel *name_{}, *state_{}, *visible_count_{}, *inspector_title_{}, *inspector_kind_{};
    QTreeWidget *navigation_{};
    QLineEdit *search_{};
    QTreeView *list_{};
    CatalogModel *items_{};
    EntryFilter *filter_{};
    QVBoxLayout *fields_{};
    QWidget *inspector_content_{};
    QLabel *locked_label_{};
    QLabel *locked_hero_{};
    QPushButton *unlock_{};
    QToolButton *add_{};
    QAction *save_action_{}, *lock_action_{}, *rotate_action_{}, *backup_action_{};
    QAction *recovery_action_{};
    QAction *import_action_{}, *kdbx_action_{}, *kdbx_export_{}, *export_action_{};
    QAction *pgp_generate_{}, *pgp_import_{}, *pgp_operations_{};
    QAction *ssh_generate_{}, *ssh_import_{}, *ssh_operations_{};
    QAction *ssh_certificate_{};
    QAction *ssh_agent_import_{};
    QAction *sign_generate_{}, *sign_import_{}, *sign_operations_{};
    QAction *edit_action_{};
    QTimer idle_timer_, reveal_timer_;
    QVariantAnimation transition_;
    QPointer<QLabel> transition_target_;
    uint64_t inspected_id_ = 0;
    bool animations_enabled_ = true;
    Clipboard clipboard_;
    int clipboard_seconds_ = 8, conceal_seconds_ = 15, lock_minutes_ = 5, theme_ = 0;
    bool dirty_ = false;
    QHash<int, QPointer<QLabel>> reveals_;
    QHash<int, QPointer<QPushButton>> reveal_buttons_;
    mutable std::array<QIcon, types.size()> type_icons_;

    QAction *action(QMenu *menu, const QString &text, const QKeySequence &shortcut,
                    const std::function<void()> &callback) {
        auto *result = menu->addAction(text);
        result->setShortcut(shortcut);
        connect(result, &QAction::triggered, this, callback);
        return result;
    }

    void buildUi() {
        auto *file = menuBar()->addMenu("&Vault");
        auto *new_vault = action(file, "New &vault…", QKeySequence::New,
            [this] { choosePath(true); });
        auto *open = action(file, "&Open vault…", QKeySequence::Open,
            [this] { choosePath(false); });
        action(file, "New &window", QKeySequence("Ctrl+Shift+N"),
            [] { (new Window)->show(); });
        save_action_ = action(file, "&Save", QKeySequence::Save, [this] { save(); });
        backup_action_ = action(file, "Save encrypted &copy…", QKeySequence("Ctrl+Shift+S"),
            [this] { backup(); });
        recovery_action_ = action(file, "Save independent &recovery copy…", {},
                                  [this] { backup(true); });
        rotate_action_ = action(file, "Change &unlock credentials…", {}, [this] { rotate(); });
        import_action_ = action(file, "&Import CSV or JSON…", {}, [this] { importExchange(); });
        kdbx_action_ = action(file, "Import &KeePass database…", {}, [this] { importKeePass(); });
        kdbx_export_ = action(file, "Export &KDBX database…", {}, [this] { exportKeePass(); });
        export_action_ = action(file, "&Export plaintext…", {}, [this] { exportExchange(); });
        file->addSeparator();
        lock_action_ = action(file, "&Lock vault", QKeySequence("Ctrl+L"), [this] { lock(); });
        action(file, "&Close window", QKeySequence::Close, [this] { close(); });

        auto *entries = menuBar()->addMenu("&Credentials");
        auto *create = action(entries, "&Add credential…", QKeySequence("Ctrl+Shift+A"),
            [this] { edit(true); });
        edit_action_ = action(entries, "&Edit selection…", QKeySequence("Ctrl+E"),
            [this] { edit(false); });
        action(entries, "&Find credentials", QKeySequence::Find,
            [this] { if (session_) search_->setFocus(); });

        auto *crypto = menuBar()->addMenu("&Cryptography");
        pgp_generate_ = action(crypto, "Generate Open&PGP key…", {}, [this] { pgpIdentity(true); });
        pgp_import_ = action(crypto, "Import OpenPGP &key…", {}, [this] { pgpIdentity(false); });
        pgp_operations_ = action(crypto, "OpenPGP &operations…", {}, [this] { pgpOperations(); });
        crypto->addSeparator();
        ssh_generate_ = action(crypto, "Generate &SSH key…", {}, [this] { sshIdentity(true); });
        ssh_import_ = action(crypto, "Import SSH ke&y…", {}, [this] { sshIdentity(false); });
        ssh_operations_ = action(crypto, "SSH signing and &agent…", {}, [this] { sshOperations(); });
        ssh_certificate_ = action(crypto, "Issue &SSH certificate…", {}, [this] { sshCertificate(); });
        ssh_agent_import_ = action(crypto, "Import public identity from SSH agent…", {},
                                   [this] { sshAgentIdentity(); });
        crypto->addSeparator();
        sign_generate_ = action(crypto, "Generate OpenSSL si&gning key…", {},
                                [this] { signingIdentity(true); });
        sign_import_ = action(crypto, "Import &PEM, DER or PKCS#12…", {},
                             [this] { signingIdentity(false); });
        sign_operations_ = action(crypto, "OpenSSL signatures and &certificates…", {},
                                  [this] { signingOperations(); });

        auto *view = menuBar()->addMenu("&View");
        auto *sidebar = action(view, "&Sidebar", QKeySequence("Ctrl+B"),
            [this] { navigation_->setVisible(!navigation_->isVisible()); });
        sidebar->setCheckable(true);
        sidebar->setChecked(true);
        action(view, "&Preferences…", QKeySequence("Ctrl+,"), [this] { preferences(); });

        auto *tools = addToolBar("Vault actions");
        tools->setMovable(false);
        tools->setFloatable(false);
        tools->setToolButtonStyle(Qt::ToolButtonTextOnly);
        auto *brand = label("  Solune  ", "Brand");
        tools->addWidget(brand);
        tools->addSeparator();
        tools->addAction(new_vault);
        tools->addAction(open);
        tools->addAction(save_action_);
        tools->addAction(lock_action_);
        auto *spacer = new QWidget;
        spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        tools->addWidget(spacer);
        add_ = new QToolButton;
        add_->setDefaultAction(create);
        add_->setObjectName("Accent");
        tools->addWidget(add_);

        stack_ = new QStackedWidget;
        setCentralWidget(stack_);
        auto *locked = new QWidget;
        auto *locked_layout = new QVBoxLayout(locked);
        locked_layout->addStretch();
        auto *mark = label({});
        mark->setPixmap(QIcon(iconPath()).pixmap(92, 92));
        mark->setAlignment(Qt::AlignCenter);
        locked_layout->addWidget(mark);
        locked_hero_ = label("Solune", "Hero");
        locked_hero_->setAlignment(Qt::AlignCenter);
        locked_layout->addWidget(locked_hero_);
        locked_label_ = label("Open an encrypted vault to begin.", "Muted");
        locked_label_->setAlignment(Qt::AlignCenter);
        locked_layout->addWidget(locked_label_);
        auto *options = new QHBoxLayout;
        options->addStretch();
        unlock_ = new QPushButton("Open vault…");
        unlock_->setObjectName("Accent");
        auto *make = new QPushButton("Create vault…");
        connect(unlock_, &QPushButton::clicked, this, [this] {
            if (path_.isEmpty()) choosePath(false);
            else openPath(path_);
        });
        connect(make, &QPushButton::clicked, this, [this] { choosePath(true); });
        options->addWidget(unlock_);
        options->addWidget(make);
        options->addStretch();
        locked_layout->addSpacing(18);
        locked_layout->addLayout(options);
        locked_layout->addStretch();
        stack_->addWidget(locked);

        working_ = new QWidget;
        auto *workspace = new QVBoxLayout(working_);
        workspace->setContentsMargins(0, 0, 0, 0);
        workspace->setSpacing(0);
        auto *splitter = new QSplitter(Qt::Horizontal);
        splitter->setChildrenCollapsible(false);
        workspace->addWidget(splitter);
        navigation_ = new QTreeWidget;
        navigation_->setObjectName("Navigation");
        navigation_->setHeaderHidden(true);
        navigation_->setIndentation(16);
        navigation_->setMinimumWidth(180);
        splitter->addWidget(navigation_);

        auto *catalog = new QWidget;
        auto *catalog_layout = new QVBoxLayout(catalog);
        catalog_layout->setContentsMargins(16, 18, 14, 14);
        name_ = label({}, "Heading");
        catalog_layout->addWidget(name_);
        search_ = new QLineEdit;
        search_->setAccessibleName("Search credentials");
        search_->setPlaceholderText("Search credentials…");
        search_->setClearButtonEnabled(true);
        catalog_layout->addWidget(search_);
        list_ = new QTreeView;
        list_->setAccessibleName("Credentials");
        list_->setRootIsDecorated(false);
        list_->setUniformRowHeights(true);
        list_->setAlternatingRowColors(true);
        list_->setSelectionBehavior(QAbstractItemView::SelectRows);
        list_->setSelectionMode(QAbstractItemView::SingleSelection);
        list_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        list_->setContextMenuPolicy(Qt::CustomContextMenu);
        items_ = new CatalogModel(this);
        filter_ = new EntryFilter;
        filter_->setParent(this);
        filter_->setSourceModel(items_);
        filter_->setSortCaseSensitivity(Qt::CaseInsensitive);
        list_->setModel(filter_);
        list_->setSortingEnabled(true);
        list_->sortByColumn(0, Qt::AscendingOrder);
        list_->header()->setStretchLastSection(false);
        list_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
        list_->header()->setSectionResizeMode(1, QHeaderView::Interactive);
        list_->header()->resizeSection(1, 160);
        catalog_layout->addWidget(list_, 1);
        visible_count_ = label({}, "Muted");
        catalog_layout->addWidget(visible_count_);
        catalog->setMinimumWidth(300);
        splitter->addWidget(catalog);

        auto *inspector = new QWidget;
        auto *right = new QVBoxLayout(inspector);
        right->setContentsMargins(18, 18, 18, 12);
        inspector_kind_ = label({}, "Muted");
        inspector_title_ = label("Select a credential", "Heading");
        inspector_title_->setWordWrap(true);
        right->addWidget(inspector_kind_);
        right->addWidget(inspector_title_);
        auto *scroll = new QScrollArea;
        scroll->setFrameShape(QFrame::NoFrame);
        scroll->setWidgetResizable(true);
        inspector_content_ = new QWidget;
        inspector_content_->setObjectName("InspectorContent");
        fields_ = new QVBoxLayout(inspector_content_);
        fields_->setContentsMargins(0, 8, 0, 0);
        fields_->setAlignment(Qt::AlignTop);
        scroll->setWidget(inspector_content_);
        right->addWidget(scroll, 1);
        inspector->setMinimumWidth(300);
        splitter->addWidget(inspector);
        splitter->setSizes({215, 455, 510});
        splitter->setStretchFactor(0, 0);
        splitter->setStretchFactor(1, 1);
        splitter->setStretchFactor(2, 1);
        stack_->addWidget(working_);
        state_ = label("Locked", "Muted");
        statusBar()->addPermanentWidget(state_);

        connect(search_, &QLineEdit::textChanged, this, [this](const QString &query) {
            filter_->terms = query.toCaseFolded().split(QRegularExpression("\\s+"),
                                                       Qt::SkipEmptyParts);
            filter_->refresh();
            updateCount();
        });
        connect(navigation_, &QTreeWidget::currentItemChanged, this,
            [this](QTreeWidgetItem *item) {
                if (!item) return;
                filter_->filter = item->data(0, entryFilterRole).toInt();
                filter_->folder = item->data(0, folderRole).toString();
                filter_->refresh();
                updateCount();
            });
        connect(list_->selectionModel(), &QItemSelectionModel::selectionChanged, this,
                [this] { inspect(); });
        connect(list_, &QTreeView::doubleClicked, this, [this] { edit(false); });
        connect(list_, &QWidget::customContextMenuRequested, this, [this](const QPoint &pos) {
            const auto item = list_->indexAt(pos);
            if (!item.isValid()) return;
            list_->setCurrentIndex(item);
            QMenu menu(this);
            menu.addAction("Edit…", this, [this] { edit(false); });
            menu.addAction("Copy secret", this, [this] { copyField(Secret); });
            SoluneEntry entry{};
            if (selected(entry)) addStatusActions(menu, entry);
            menu.exec(list_->viewport()->mapToGlobal(pos));
        });
        switchPage();
    }

    void choosePath(bool create) {
        const QString name = create
            ? QFileDialog::getSaveFileName(this, "Create Solune vault", {}, "Solune vault (*.sol)")
            : QFileDialog::getOpenFileName(this, "Open Solune vault", {},
                                          "Solune vault or backup (*.sol *.sol.bak);;All files (*)");
        if (name.isEmpty()) return;
        openPath(create && !name.endsWith(".sol", Qt::CaseInsensitive) ? name + ".sol" : name,
                 create);
    }

    void switchPage() {
        const bool locking = !session_ && stack_->currentIndex() == 1;
        stopTransition();
        stack_->setCurrentIndex(session_ ? 1 : 0);
        if (locking) animateHeading(locked_hero_);
        const QString name = QFileInfo(path_).fileName();
        setWindowTitle(name.isEmpty() ? "Solune" : name + " — Solune");
        name_->setText(name);
        locked_label_->setText(name.isEmpty() ? "Open an encrypted vault to begin." : name);
        unlock_->setText(name.isEmpty() ? "Open vault…" : "Unlock vault…");
        markDirty(dirty_);
        lock_action_->setEnabled(session_);
        rotate_action_->setEnabled(session_);
        backup_action_->setEnabled(session_);
        recovery_action_->setEnabled(session_);
        import_action_->setEnabled(session_);
        kdbx_action_->setEnabled(session_);
        kdbx_export_->setEnabled(session_);
        export_action_->setEnabled(session_);
        pgp_generate_->setEnabled(session_);
        pgp_import_->setEnabled(session_);
        pgp_operations_->setEnabled(session_);
        ssh_generate_->setEnabled(session_);
        ssh_import_->setEnabled(session_);
        ssh_operations_->setEnabled(session_);
        ssh_certificate_->setEnabled(session_);
        ssh_agent_import_->setEnabled(session_);
        sign_generate_->setEnabled(session_);
        sign_import_->setEnabled(session_);
        sign_operations_->setEnabled(session_);
        add_->setEnabled(session_);
        edit_action_->setEnabled(false);
    }

    void stopTransition() {
        transition_.stop();
        if (!transition_target_) return;
        transition_target_->setGraphicsEffect(nullptr);
        transition_target_.clear();
    }

    void animateHeading(QLabel *heading) {
        if (!animations_enabled_ || !heading->isVisible() ||
            QWidget::style()->styleHint(QStyle::SH_Widget_Animation_Duration) <= 0) return;
        if (transition_target_ == heading && transition_.state() == QAbstractAnimation::Running)
            return;
        stopTransition();
        auto *opacity = new QGraphicsOpacityEffect;
        opacity->setOpacity(0.74);
        heading->setGraphicsEffect(opacity);
        transition_target_ = heading;
        transition_.setStartValue(0.74);
        transition_.start();
    }

    void markDirty(bool changed) {
        dirty_ = changed;
        save_action_->setEnabled(session_ && dirty_);
        state_->setText(session_ ? (dirty_ ? "Unlocked · unsaved changes" : "Unlocked")
                                 : "Locked");
    }

    void beginProtectedWork() {
        // An operation may block Qt timers while its cryptographic engine runs.
        conceal();
        clipboard_.clear();
        QApplication::setOverrideCursor(Qt::WaitCursor);
    }

    bool save(bool notify = true) {
        if (!session_ || !dirty_) return true;
        bool uncertain = false;
        beginProtectedWork();
        const char *error = solune_save(session_, &uncertain);
        QApplication::restoreOverrideCursor();
        if (error) {
            if (notify) rejectError(this, "Could not save vault", error);
            return false;
        }
        markDirty(false);
        statusBar()->showMessage(uncertain ?
            "Vault published · folder synchronization failed" : "Vault saved", 8000);
        return true;
    }

    bool finishEditing() {
        if (!dirty_) return true;
        const auto answer = QMessageBox::question(this, "Save vault changes?",
            "Save changes before closing the unlocked vault?",
            QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel, QMessageBox::Save);
        if (answer == QMessageBox::Save) return save();
        return answer == QMessageBox::Discard;
    }

    void release() {
        idle_timer_.stop();
        conceal();
        clipboard_.clear();
        if (session_) solune_close(session_);
        session_ = nullptr;
        navigation_->clear();
        filter_->filter = All;
        filter_->folder.clear();
        items_->replace({});
        search_->clear();
        markDirty(false);
        switchPage();
        inspect();
    }

    void lock() {
        if (finishEditing()) release();
    }

    void timeout() {
        if (!session_) return;
        conceal();
        clipboard_.clear();
        if (QWidget *modal = QApplication::activeModalWidget()) {
            if (modal->window() != this && isAncestorOf(modal)) {
                if (auto *dialog = qobject_cast<QDialog *>(modal)) dialog->reject();
            }
            idle_timer_.start(1000);
            return;
        }
        if (save(false)) {
            release();
            return;
        }
        const QString recovery = path_ + ".recovery-" +
            QUuid::createUuid().toString(QUuid::WithoutBraces) + ".sol";
        auto destination = QFile::encodeName(recovery);
        if (const char *error = solune_backup(session_, destination.constData())) {
            statusBar()->showMessage("Auto-lock paused · " + friendlyError(error), 15000);
            idle_timer_.start(15000);
            return;
        }
        release();
        QMessageBox::warning(this, "Vault locked", "Unsaved changes were sealed in:\n" + recovery);
    }

    void rotate() {
        if (!session_) return;
        if (QMessageBox::question(this, "Change unlock credentials",
            "The automatic .bak file will retain the previous credentials. Keep or remove it "
            "according to your recovery needs.") != QMessageBox::Yes) return;
        SoluneCost cost{};
        solune_cost(session_, &cost);
        SoluneHardwareKey key{};
        const bool has_token = solune_hardware_session(session_, &key.spec);
        FactorsDialog dialog(this, "Change unlock credentials", path_, true, cost, false, false,
                             true, has_token ? &key.spec : nullptr);
        if (dialog.exec() != QDialog::Accepted) return;
        auto password = dialog.takePassword();
        auto keyfile = dialog.keyfile();
        bool uncertain = false;
        beginProtectedWork();
        QString hardware_error;
        if (dialog.usesToken()) {
            if (const char *error = solune_hardware_new(dialog.tokenSlot(), !password.isEmpty(),
                                                      !keyfile.isEmpty(), &key.spec))
                hardware_error = friendlyError(error);
            if (hardware_error.isEmpty()) hardware_error = hardware::response(key);
        }
        const char *error = hardware_error.isEmpty()
            ? solune_rotate_with_hardware(session_, span(password), optionalPath(keyfile),
                                          dialog.usesToken() ? &key : nullptr,
                                          dialog.cost(), &uncertain)
            : nullptr;
        QApplication::restoreOverrideCursor();
        wipe(password);
        solune_wipe(key.response, sizeof(key.response));
        if (!hardware_error.isEmpty()) {
            QMessageBox::warning(this, "Could not use YubiKey", hardware_error);
            return;
        }
        if (error) return rejectError(this, "Could not change credentials", error);
        markDirty(false);
        clipboard_.clear();
        conceal();
        statusBar()->showMessage(uncertain ?
            "Credentials changed · folder synchronization failed" : "Unlock credentials changed",
            8000);
    }

    void backup(bool recovery = false) {
        if (!session_) return;
        QString name = QFileDialog::getSaveFileName(this, "Save encrypted copy", {},
                                                    "Solune vault (*.sol)");
        if (name.isEmpty()) return;
        if (!name.endsWith(".sol", Qt::CaseInsensitive)) name += ".sol";
        auto encoded = QFile::encodeName(name);
        const char *error = nullptr;
        if (recovery) {
            FactorsDialog dialog(this, "Choose separate recovery credentials", name, true,
                                 {65536, 3, 1});
            if (dialog.exec() != QDialog::Accepted) return;
            auto password = dialog.takePassword();
            const auto keyfile = dialog.keyfile();
            beginProtectedWork();
            error = solune_recovery_copy(session_, encoded.constData(), span(password),
                                         optionalPath(keyfile), dialog.cost());
            QApplication::restoreOverrideCursor();
            wipe(password);
        } else {
            beginProtectedWork();
            error = solune_backup(session_, encoded.constData());
            QApplication::restoreOverrideCursor();
        }
        if (error) return rejectError(this, "Could not save copy", error);
        statusBar()->showMessage(recovery ? "Independent recovery copy saved" : "Encrypted copy saved",
                                 5000);
    }

    void importExchange() {
        if (!session_) return;
        const QString name = QFileDialog::getOpenFileName(this, "Import credentials", {},
                                                         "Credential file (*.csv *.json)");
        if (name.isEmpty()) return;
        const auto path = QFile::encodeName(name);
        SoluneBytes bytes{};
        if (const char *error = solune_exchange_read(path.constData(), &bytes))
            return rejectError(this, "Could not read import", error);
        const QByteArrayView source(reinterpret_cast<const char *>(bytes.pointer),
                                    qsizetype(bytes.length));
        exchange::Drafts drafts;
        const auto error = name.endsWith(".json", Qt::CaseInsensitive)
            ? exchange::decodeJson(source, drafts) : exchange::decodeCsv(source, drafts);
        solune_exchange_free(bytes);
        if (!error.isEmpty()) {
            QMessageBox::warning(this, "Could not import credentials", error);
            return;
        }
        if (drafts.empty()) {
            statusBar()->showMessage("The file contains no credentials.", 5000);
            return;
        }
        if (QMessageBox::question(this, "Import credentials",
                QString("Add %1 credentials to this vault?").arg(drafts.size()))
            != QMessageBox::Yes) return;
        std::vector<SoluneEntry> entries;
        entries.reserve(drafts.size());
        for (const auto &draft : drafts) entries.push_back(draft.view());
        if (const char *failure = solune_import(session_, entries.data(), entries.size()))
            return rejectError(this, "Could not import credentials", failure);
        markDirty(true);
        rebuild();
        statusBar()->showMessage(QString("Imported %1 credentials").arg(drafts.size()), 5000);
    }

    void exportExchange() {
        if (!session_) return;
        if (QMessageBox::warning(this, "Export plaintext secrets",
            "The export contains passwords, private keys and other secrets in plaintext, "
            "including archived and deleted entries. Attachments, history and extra custom fields "
            "are excluded. "
            "Only open CSV exports as plain text "
            "or with spreadsheet formula interpretation disabled.",
            QMessageBox::Save | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Save)
            return;
        QString selected;
        QString name = QFileDialog::getSaveFileName(this, "Export plaintext credentials", {},
                                                    "JSON (*.json);;CSV (*.csv)", &selected);
        if (name.isEmpty()) return;
        const bool json = selected.startsWith("JSON");
        const QString extension = json ? ".json" : ".csv";
        if (!name.endsWith(extension, Qt::CaseInsensitive)) name += extension;
        const auto path = QFile::encodeName(name);
        QByteArray output;
        const bool encoded = exchange::encode(session_, json, output);
        if (!encoded) {
            wipe(output);
            return rejectError(this, "Could not export credentials", "ExportTooLarge");
        }
        const char *error = solune_exchange_write(path.constData(), span(output));
        wipe(output);
        if (error) return rejectError(this, "Could not export credentials", error);
        statusBar()->showMessage("Plaintext export written", 5000);
    }

    void importKeePass() {
        if (!session_) return;
        const auto engine = QStandardPaths::findExecutable("keepassxc-cli");
        if (engine.isEmpty()) {
            QMessageBox::warning(this, "KeePassXC is unavailable",
                                 "Install KeePassXC to import KDBX databases.");
            return;
        }
        const auto path = QFileDialog::getOpenFileName(this, "Import KeePass database", {},
                                                      "KeePass database (*.kdbx)");
        if (path.isEmpty()) return;
        FactorsDialog dialog(this, "Unlock KeePass database", path, false, {}, true);
        if (dialog.exec() != QDialog::Accepted) return;
        QByteArray original;
        if (const char *failure = readPayload(path, original))
            return rejectError(this, "Could not read KeePass database", failure);
        QByteArray xml;
        auto password = dialog.takePassword();
        beginProtectedWork();
        auto error = keepass::run(engine, original, password, dialog.keyfilePath(),
                                  dialog.hardware(), xml);
        exchange::Drafts drafts;
        keepass::BinaryCache resources;
        if (error.isEmpty()) error = keepass::decode(xml, drafts, &resources);
        const auto unavailable = error.isEmpty() ? keepass::materialize(
            engine, original, password, dialog.keyfilePath(), dialog.hardware(), resources, drafts
        ) : 0;
        wipe(password);
        QApplication::restoreOverrideCursor();
        if (!error.isEmpty()) {
            wipe(xml);
            QMessageBox::warning(this, "Could not import KeePass database", error);
            return;
        }
        auto summary = QString("Add %1 credentials? The import retains the original KDBX and "
                               "its XML export as encrypted attachments. Up to 10 recent "
                               "revisions per entry can be restored in Solune.").arg(drafts.size());
        if (unavailable) summary += QString("\n\n%1 attachment or icon references could only "
                                            "be preserved in the source KDBX.").arg(unavailable);
        const auto answer = QMessageBox::question(this, "Import KeePass database", summary);
        if (answer != QMessageBox::Yes) {
            wipe(xml);
            return;
        }
        const auto title = QString("KeePass import · %1").arg(QFileInfo(path).fileName()).toUtf8();
        const char *failure = keepass::commit(session_, drafts, title, xml, original);
        wipe(xml);
        if (failure) return rejectError(this, "Could not import KeePass database", failure);
        markDirty(true);
        rebuild();
        statusBar()->showMessage("KeePass database imported", 5000);
    }

    void exportKeePass() {
        if (!session_) return;
        const auto engine = QStandardPaths::findExecutable("keepassxc-cli");
        if (engine.isEmpty()) {
            QMessageBox::warning(this, "KeePassXC is unavailable",
                                 "Install KeePassXC to export KDBX databases.");
            return;
        }
        if (QMessageBox::question(this, "Export KeePass database",
            "KeePassXC applies its own KDBX encryption and unlock credentials. "
            "Solune types and extra fields are exported as KeePass custom fields.") !=
            QMessageBox::Yes) return;
        auto path = QFileDialog::getSaveFileName(this, "Export KeePass database", "credentials.kdbx",
                                                 "KeePass database (*.kdbx)");
        if (path.isEmpty()) return;
        if (!path.endsWith(".kdbx", Qt::CaseInsensitive)) path += ".kdbx";
        FactorsDialog dialog(this, "Choose KDBX unlock credentials", path, true, {}, true, true);
        if (dialog.exec() != QDialog::Accepted) return;
        QByteArray xml;
        beginProtectedWork();
        auto error = keepass::encode(session_, xml);
        if (error.isEmpty())
            error = keepass::seal(engine, xml, dialog.takePassword(), dialog.keyfilePath(), path);
        wipe(xml);
        QApplication::restoreOverrideCursor();
        if (!error.isEmpty()) {
            QMessageBox::warning(this, "Could not export KeePass database", error);
            return;
        }
        statusBar()->showMessage("Encrypted KDBX export written", 5000);
    }

    void pgpIdentity(bool generate_key) {
        if (!session_) return;
        openpgp::Engine engine;
        if (!engine.available()) {
            QMessageBox::warning(this, "OpenPGP unavailable",
                                 "GnuPG, gpgconf and a writable /dev/shm are required.");
            return;
        }
        QString file;
        if (!generate_key) {
            file = QFileDialog::getOpenFileName(this, "Import OpenPGP certificate or secret key");
            if (file.isEmpty()) return;
        }
        QDialog dialog(this);
        dialog.setWindowTitle(generate_key ? "Generate OpenPGP key" : "Import OpenPGP key");
        dialog.setMinimumWidth(470);
        auto *form = new QFormLayout(&dialog);
        auto *identity = new QLineEdit;
        identity->setPlaceholderText("Full name <email@example.org>");
        identity->setMaxLength(256);
        auto *expiration = new QSpinBox;
        expiration->setRange(1, 3650);
        expiration->setValue(365);
        expiration->setSuffix(" days");
        auto *password = new QLineEdit;
        password->setEchoMode(QLineEdit::Password);
        password->setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhHiddenText |
                                       Qt::ImhNoPredictiveText);
        password->setMaxLength(1024);
        password->setPlaceholderText("Optional");
        if (generate_key) {
            form->addRow("User ID", identity);
            form->addRow("Expires in", expiration);
            form->addRow(label("Ed25519 signing key with a Curve25519 encryption subkey", "Muted"));
        } else {
            identity->hide();
            expiration->hide();
            form->addRow(label(QFileInfo(file).fileName(), "Muted"));
        }
        if (!identity->parent()) identity->setParent(&dialog);
        if (!expiration->parent()) expiration->setParent(&dialog);
        form->addRow("Key passphrase", password);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        form->addRow(buttons);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        if (dialog.exec() != QDialog::Accepted) return;
        QString user_id = identity->text().trimmed();
        if (generate_key && user_id.isEmpty()) return rejectError(this, "User ID required", "RequiredTitle");
        QString fingerprint;
        QString error;
        QByteArray passphrase = password->text().toUtf8();
        password->setText({});
        QByteArray public_key;
        QByteArray secret_key;
        {
            beginProtectedWork();
            if (generate_key) {
                error = engine.generate(user_id, QString::number(expiration->value()) + "d",
                                        passphrase, fingerprint);
            } else {
                SoluneBytes source{};
                const auto path = QFile::encodeName(file);
                if (const char *failure = solune_exchange_read(path.constData(), &source))
                    error = friendlyError(failure);
                else {
                    QByteArray key(reinterpret_cast<const char *>(source.pointer),
                                   qsizetype(source.length));
                    solune_exchange_free(source);
                    error = engine.importKey(key);
                    wipe(key);
                    if (error.isEmpty()) error = engine.fingerprint(false, fingerprint, user_id);
                }
            }
            if (error.isEmpty()) error = engine.exportKey(fingerprint, false, passphrase, public_key);
            if (error.isEmpty()) {
                QString private_fingerprint, private_identity;
                if (!generate_key)
                    error = engine.fingerprint(true, private_fingerprint, private_identity, true);
                if (error.isEmpty() && (generate_key || !private_fingerprint.isEmpty()))
                    error = engine.exportKey(fingerprint, true, passphrase, secret_key);
            }
            QApplication::restoreOverrideCursor();
        }
        if (!error.isEmpty() || public_key.isEmpty() || (generate_key && secret_key.isEmpty())) {
            wipe(secret_key);
            wipe(passphrase);
            QMessageBox::warning(this, "OpenPGP key could not be saved",
                error.isEmpty() ? "GnuPG did not return the expected key material." : error);
            return;
        }
        SoluneEntry entry{};
        entry.kind = 3;
        if (generate_key)
            entry.expiration = QDateTime::currentDateTime().addDays(expiration->value()).toSecsSinceEpoch();
        const auto fingerprint_bytes = fingerprint.toLatin1();
        const auto identity_bytes = user_id.isEmpty() ? fingerprint_bytes : user_id.toUtf8();
        entry.fields[Title] = span(identity_bytes);
        entry.fields[Account] = span(identity_bytes);
        entry.fields[Target] = span(fingerprint_bytes);
        entry.fields[PublicData] = span(public_key);
        entry.fields[Secret] = span(secret_key);
        if (!secret_key.isEmpty()) entry.fields[Auxiliary] = span(passphrase);
        uint64_t id{};
        const char *failure = solune_put(session_, &entry, &id);
        wipe(secret_key);
        wipe(passphrase);
        if (failure) return rejectError(this, "Could not store OpenPGP identity", failure);
        if (generate_key) {
            const auto revocation = QFile::encodeName(engine.revocationPath(fingerprint));
            if (!revocation.isEmpty()) {
                if (const char *error = solune_attach(session_, id,
                        span(QByteArray("revocation-certificate.rev")), revocation.constData()))
                    rejectError(this, "Key stored but revocation certificate could not be attached", error);
            }
        }
        markDirty(true);
        rebuild(id);
    }

    void pgpOperations() {
        if (!session_) return;
        QDialog dialog(this);
        dialog.setWindowTitle("OpenPGP operations");
        dialog.resize(640, 570);
        auto *layout = new QVBoxLayout(&dialog);
        layout->addWidget(label("OpenPGP operations", "Heading"));
        auto *form = new QFormLayout;
        auto *operation = new QComboBox;
        operation->addItems({"Encrypt", "Decrypt", "Detached signature", "Cleartext signature",
                             "Verify signature"});
        auto *identity = new QComboBox;
        for (size_t index = 0; index < solune_count(session_); ++index) {
            SoluneEntry entry{};
            if (!solune_at(session_, index, &entry) || entry.kind != 3 || entry.status != 0) continue;
            identity->addItem(text(entry.fields[Title]), qulonglong(entry.id));
        }
        if (identity->count() == 0) {
            QMessageBox::information(this, "OpenPGP identities",
                                     "Import or generate an OpenPGP key in the active vault.");
            return;
        }
        form->addRow("Operation", operation);
        form->addRow("Identity", identity);
        QList<uint64_t> extra_recipients;
        auto *recipients = new QPushButton("Select additional recipients…");
        form->addRow(recipients);
        connect(operation, &QComboBox::currentIndexChanged, &dialog, [form, recipients](int mode) {
            form->setRowVisible(recipients, mode == 0);
        });
        connect(recipients, &QPushButton::clicked, &dialog, [&] {
            QDialog select(&dialog);
            select.setWindowTitle("Additional OpenPGP recipients");
            auto *content = new QVBoxLayout(&select);
            auto *list = new QListWidget;
            for (int index = 0; index < identity->count(); ++index) {
                const auto id = identity->itemData(index, Qt::UserRole).toULongLong();
                if (id == identity->currentData().toULongLong()) continue;
                auto *item = new QListWidgetItem(identity->itemText(index), list);
                item->setData(Qt::UserRole, qulonglong(id));
                item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
                item->setCheckState(extra_recipients.contains(id) ? Qt::Checked : Qt::Unchecked);
            }
            content->addWidget(list);
            auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
            connect(buttons, &QDialogButtonBox::accepted, &select, &QDialog::accept);
            connect(buttons, &QDialogButtonBox::rejected, &select, &QDialog::reject);
            content->addWidget(buttons);
            if (select.exec() != QDialog::Accepted) return;
            extra_recipients.clear();
            for (int row = 0; row < list->count(); ++row)
                if (list->item(row)->checkState() == Qt::Checked)
                    extra_recipients.push_back(list->item(row)->data(Qt::UserRole).toULongLong());
            recipients->setText(extra_recipients.empty() ? "Select additional recipients…" :
                                QString("%1 additional recipients · Edit…").arg(extra_recipients.size()));
        });
        QString input_file, signature_file;
        auto *choose = new QPushButton("Choose input file…");
        auto *choose_signature = new QPushButton("Choose detached signature…");
        auto *use_text = new QPushButton("Use text");
        auto *files = new QHBoxLayout;
        files->addWidget(choose);
        files->addWidget(choose_signature);
        files->addWidget(use_text);
        form->addRow(files);
        layout->addLayout(form);
        auto *input = new QPlainTextEdit;
        input->setPlaceholderText("Enter text or choose a file");
        input->setUndoRedoEnabled(false);
        input->setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
        auto *output = new QPlainTextEdit;
        output->setPlaceholderText("Output preview");
        output->setReadOnly(true);
        output->setUndoRedoEnabled(false);
        layout->addWidget(input, 1);
        layout->addWidget(output, 1);
        auto *actions = new QDialogButtonBox(QDialogButtonBox::Close);
        auto *run = actions->addButton("Run", QDialogButtonBox::ActionRole);
        auto *save_output = actions->addButton("Save output…", QDialogButtonBox::ActionRole);
        save_output->setEnabled(false);
        layout->addWidget(actions);
        connect(actions, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        connect(choose, &QPushButton::clicked, &dialog, [&] {
            const auto file = QFileDialog::getOpenFileName(&dialog, "Choose OpenPGP input file");
            if (file.isEmpty()) return;
            input_file = file;
            choose->setText(QFileInfo(file).fileName());
            input->setEnabled(false);
        });
        connect(choose_signature, &QPushButton::clicked, &dialog, [&] {
            signature_file = QFileDialog::getOpenFileName(&dialog, "Choose detached signature");
            choose_signature->setText(signature_file.isEmpty() ? "Choose detached signature…" :
                                      QFileInfo(signature_file).fileName());
        });
        connect(use_text, &QPushButton::clicked, &dialog, [&] {
            input_file.clear();
            signature_file.clear();
            choose->setText("Choose input file…");
            choose_signature->setText("Choose detached signature…");
            input->setEnabled(true);
        });
        const auto load_file = [&](const QString &filename, QByteArray &result) -> const char * {
            const auto path = QFile::encodeName(filename);
            SoluneBytes data{};
            if (const char *error = solune_exchange_read(path.constData(), &data)) return error;
            result = QByteArray(reinterpret_cast<const char *>(data.pointer), qsizetype(data.length));
            solune_exchange_free(data);
            return nullptr;
        };
        QByteArray result;
        bool cleartext = false;
        connect(run, &QPushButton::clicked, &dialog, [&] {
            wipe(result);
            output->clear();
            save_output->setEnabled(false);
            SoluneEntry entry{};
            if (!session_ || !solune_get(session_, identity->currentData().toULongLong(), &entry))
                return;
            const int mode = operation->currentIndex();
            const bool needs_private = mode >= 1 && mode <= 3;
            const auto material = entry.fields[needs_private ? Secret : PublicData];
            if (!material.length) {
                QMessageBox::warning(&dialog, "OpenPGP key missing",
                                     needs_private ? "This operation needs a secret key."
                                                   : "This operation needs a public key.");
                return;
            }
            QByteArray source;
            QByteArray signature;
            QByteArray status;
            if (input_file.isEmpty()) source = input->toPlainText().toUtf8();
            else if (const char *error = load_file(input_file, source))
                return rejectError(&dialog, "Could not read input", error);
            if (mode == 4 && !signature_file.isEmpty()) {
                if (const char *error = load_file(signature_file, signature)) {
                    wipe(source);
                    return rejectError(&dialog, "Could not read signature", error);
                }
            }
            QByteArray key(reinterpret_cast<const char *>(material.pointer), qsizetype(material.length));
            QByteArray passphrase = exchange::cell(entry, Auxiliary);
            beginProtectedWork();
            openpgp::Engine engine;
            auto error = engine.importKey(key);
            wipe(key);
            QString fingerprint, uid;
            if (error.isEmpty()) error = engine.fingerprint(needs_private, fingerprint, uid);
            if (error.isEmpty()) {
                if (mode == 0) {
                    QStringList command{"--armor", "--trust-model", "always", "--recipient", fingerprint};
                    QSet<QString> selected_fingerprints{fingerprint};
                    for (const auto id : extra_recipients) {
                        if (id == entry.id) continue;
                        SoluneEntry recipient{};
                        if (!solune_get(session_, id, &recipient) || !recipient.fields[PublicData].length) {
                            error = "An additional recipient has no public key.";
                            break;
                        }
                        const auto certificate = exchange::cell(recipient, PublicData);
                        QString recipient_fingerprint;
                        error = engine.identify(certificate, recipient_fingerprint);
                        if (error.isEmpty()) error = engine.importKey(certificate);
                        if (!error.isEmpty()) break;
                        if (selected_fingerprints.contains(recipient_fingerprint)) continue;
                        selected_fingerprints.insert(recipient_fingerprint);
                        command += QStringList{"--recipient", recipient_fingerprint};
                    }
                    if (error.isEmpty()) error = engine.run(command + QStringList{"--encrypt"},
                                                             source, result);
                } else if (mode == 1) {
                    error = engine.run({"--decrypt"}, source, result, &passphrase, &status);
                    if (error.isEmpty() && !status.contains("[GNUPG:] DECRYPTION_OKAY"))
                        error = "GnuPG did not confirm successful decryption.";
                } else if (mode == 2 || mode == 3) {
                    error = engine.run({"--armor", "--local-user", fingerprint,
                                        mode == 2 ? "--detach-sign" : "--clearsign"},
                                       source, result, &passphrase);
                } else error = engine.verify(source, signature, status);
            }
            QApplication::restoreOverrideCursor();
            wipe(source);
            wipe(signature);
            wipe(passphrase);
            if (!error.isEmpty()) {
                wipe(status);
                wipe(result);
                QMessageBox::warning(&dialog, "OpenPGP operation failed", error);
                return;
            }
            if (mode == 4) {
                const auto signer = openpgp::validSigner(status);
                output->setPlainText(signer.isEmpty() ? "No valid signature was reported." :
                    "Valid signature under the supplied certificate.\nSigning fingerprint: " +
                    signer + "\nIdentity trust has not been established.");
            } else if (result.size() <= 64 * 1024 &&
                       QString::fromUtf8(result).toUtf8() == result && !result.contains(char(0))) {
                output->setPlainText(QString::fromUtf8(result));
            } else {
                output->setPlainText(QString("Output ready to save · %1 bytes").arg(result.size()));
            }
            cleartext = mode == 1 || mode == 3;
            save_output->setEnabled(mode != 4);
            wipe(status);
            solune_touch(session_, entry.id);
            markDirty(true);
        });
        connect(save_output, &QPushButton::clicked, &dialog, [&] {
            if (cleartext && QMessageBox::warning(&dialog, "Write plaintext output",
                "Write the output to a plaintext file?",
                QMessageBox::Save | QMessageBox::Cancel) != QMessageBox::Save) return;
            const auto path = QFile::encodeName(QFileDialog::getSaveFileName(&dialog, "Save output"));
            if (path.isEmpty()) return;
            if (const char *error = solune_exchange_write(path.constData(), span(result)))
                rejectError(&dialog, "Could not save output", error);
        });
        dialog.exec();
        input->clear();
        output->clear();
        wipe(result);
    }

    void inspectOpenPgp(uint64_t id) {
        SoluneEntry entry{};
        if (!session_ || !solune_get(session_, id, &entry)) return;
        openpgp::Engine engine;
        auto error = engine.importKey(exchange::cell(entry, PublicData));
        QByteArray listing;
        if (error.isEmpty()) error = engine.inspect(listing);
        if (!error.isEmpty()) {
            QMessageBox::warning(this, "Could not inspect OpenPGP key", error);
            return;
        }
        QDialog dialog(this);
        dialog.setWindowTitle("OpenPGP key details");
        dialog.resize(560, 325);
        auto *layout = new QVBoxLayout(&dialog);
        layout->addWidget(label(text(entry.fields[Title]), "Heading"));
        auto *details = new QPlainTextEdit(QString::fromUtf8(listing));
        details->setReadOnly(true);
        details->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        layout->addWidget(details);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        dialog.exec();
    }

    void manageOpenPgp(uint64_t id) {
        SoluneEntry entry{};
        if (!session_ || !solune_get(session_, id, &entry)) return;
        bool ok = false;
        const auto choice = QInputDialog::getItem(this, "Manage OpenPGP key", "Change",
            {"Add user ID", "Add encryption subkey", "Add signing subkey", "Set expiration"},
            0, false, &ok);
        if (!ok) return;
        QString uid;
        int days = 365;
        if (choice == "Add user ID") {
            uid = QInputDialog::getText(this, "Add OpenPGP user ID", "User ID",
                                        QLineEdit::Normal, {}, &ok).trimmed();
            if (!ok || uid.isEmpty() || uid.size() > 256) return;
        } else {
            days = QInputDialog::getInt(this, "OpenPGP expiration", "Days", 365, 1, 3650, 1, &ok);
            if (!ok) return;
        }
        openpgp::Engine engine;
        auto secret = exchange::cell(entry, Secret);
        auto password = exchange::cell(entry, Auxiliary);
        auto public_key = exchange::cell(entry, PublicData);
        QByteArray ignored;
        QString fingerprint, identity;
        beginProtectedWork();
        auto error = engine.importKey(secret);
        wipe(secret);
        if (error.isEmpty()) error = engine.importKey(public_key);
        if (error.isEmpty()) error = engine.fingerprint(true, fingerprint, identity);
        if (error.isEmpty()) {
            const auto expires = QString::number(days) + "d";
            QStringList command;
            if (choice == "Add user ID") command = {"--quick-add-uid", "--", fingerprint, uid};
            else if (choice == "Set expiration") command = {"--quick-set-expire", fingerprint, expires};
            else if (choice == "Add encryption subkey")
                command = {"--quick-add-key", fingerprint, "cv25519", "encr", expires};
            else command = {"--quick-add-key", fingerprint, "ed25519", "sign", expires};
            error = engine.run(command, {}, ignored, &password);
            if (error.isEmpty() && choice == "Set expiration")
                error = engine.run({"--quick-set-expire", fingerprint, expires, "*"},
                                   {}, ignored, &password);
        }
        public_key.clear();
        if (error.isEmpty()) error = engine.exportKey(fingerprint, false, password, public_key);
        if (error.isEmpty()) error = engine.exportKey(fingerprint, true, password, secret);
        QApplication::restoreOverrideCursor();
        if (!error.isEmpty()) {
            wipe(secret);
            wipe(password);
            QMessageBox::warning(this, "Could not update OpenPGP key", error);
            return;
        }
        if (choice == "Set expiration")
            entry.expiration = QDateTime::currentDateTime().addDays(days).toSecsSinceEpoch();
        entry.fields[PublicData] = span(public_key);
        entry.fields[Secret] = span(secret);
        uint64_t updated{};
        const char *failure = solune_put(session_, &entry, &updated);
        wipe(secret);
        wipe(password);
        if (failure) return rejectError(this, "Could not store OpenPGP key", failure);
        markDirty(true);
        QTimer::singleShot(0, this, [this, updated] { rebuild(updated); });
    }

    void certifyOpenPgp(uint64_t id) {
        SoluneEntry target{};
        if (!session_ || !solune_get(session_, id, &target)) return;
        QDialog dialog(this);
        dialog.setWindowTitle("Certify OpenPGP user IDs");
        auto *form = new QFormLayout(&dialog);
        auto *signer = new QComboBox;
        for (size_t index = 0; index < solune_count(session_); ++index) {
            SoluneEntry other{}, private_fields{};
            if (solune_at(session_, index, &other) && other.id != id && other.kind == 3 &&
                other.status == 0 && solune_get(session_, other.id, &private_fields) &&
                private_fields.fields[Secret].length)
                signer->addItem(text(other.fields[Title]), qulonglong(other.id));
        }
        form->addRow("Certifying key", signer);
        const auto fingerprint_hint = text(target.fields[Target]);
        const auto message = "This operation signs the user IDs on the selected certificate. "
                             "Verify ownership before certifying.\n" + fingerprint_hint;
        auto *explanation = label(message, "Muted");
        explanation->setWordWrap(true);
        form->addRow(explanation);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        buttons->button(QDialogButtonBox::Ok)->setEnabled(signer->count());
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        form->addRow(buttons);
        if (dialog.exec() != QDialog::Accepted) return;
        SoluneEntry private_key{};
        if (!solune_get(session_, signer->currentData().toULongLong(), &private_key)) return;
        openpgp::Engine verifier;
        auto error = verifier.importKey(exchange::cell(target, PublicData));
        QString fingerprint, ignored;
        if (error.isEmpty()) error = verifier.fingerprint(false, fingerprint, ignored);
        openpgp::Engine engine;
        auto secret = exchange::cell(private_key, Secret);
        auto password = exchange::cell(private_key, Auxiliary);
        QString signer_fingerprint, uid;
        QByteArray certified;
        if (error.isEmpty()) error = engine.importKey(secret);
        wipe(secret);
        if (error.isEmpty()) error = engine.fingerprint(true, signer_fingerprint, uid);
        if (error.isEmpty()) error = engine.importKey(exchange::cell(target, PublicData));
        if (error.isEmpty()) {
            QByteArray output;
            error = engine.run({"--local-user", signer_fingerprint, "--quick-sign-key", fingerprint},
                               {}, output, &password);
        }
        if (error.isEmpty()) error = engine.exportKey(fingerprint, false, password, certified);
        wipe(password);
        if (!error.isEmpty()) {
            QMessageBox::warning(this, "Could not certify OpenPGP key", error);
            return;
        }
        target.fields[PublicData] = span(certified);
        uint64_t updated{};
        if (const char *failure = solune_put(session_, &target, &updated))
            return rejectError(this, "Could not store certification", failure);
        markDirty(true);
        QTimer::singleShot(0, this, [this, updated] { rebuild(updated); });
    }

    static QString askpassProgram() {
        return QApplication::applicationDirPath() + "/solune-askpass";
    }

    const char *readPayload(const QString &filename, QByteArray &result) const {
        const auto path = QFile::encodeName(filename);
        SoluneBytes bytes{};
        if (const char *error = solune_exchange_read(path.constData(), &bytes)) return error;
        result = QByteArray(reinterpret_cast<const char *>(bytes.pointer), qsizetype(bytes.length));
        solune_exchange_free(bytes);
        return nullptr;
    }

    void sshIdentity(bool generate_key) {
        if (!session_) return;
        ssh::Workspace workspace(askpassProgram());
        if (!workspace.available()) {
            QMessageBox::warning(this, "SSH unavailable", "OpenSSH, the Solune askpass helper "
                                 "and a writable /dev/shm are required.");
            return;
        }
        QString file;
        if (!generate_key) {
            file = QFileDialog::getOpenFileName(this, "Import SSH public or private key");
            if (file.isEmpty()) return;
        }
        QDialog dialog(this);
        dialog.setWindowTitle(generate_key ? "Generate SSH identity" : "Import SSH identity");
        dialog.setMinimumWidth(410);
        auto *form = new QFormLayout(&dialog);
        auto *title = new QLineEdit(generate_key ? "" : QFileInfo(file).fileName());
        auto *user = new QLineEdit;
        auto *host = new QLineEdit;
        host->setPlaceholderText("host.example:22");
        auto *algorithm = new QComboBox(&dialog);
        algorithm->addItems({"Ed25519", "RSA 3072", "RSA 4096", "ECDSA P-256", "ECDSA P-384",
                             "ECDSA P-521"});
        auto *passphrase = new QLineEdit;
        passphrase->setEchoMode(QLineEdit::Password);
        passphrase->setMaxLength(1024);
        passphrase->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhSensitiveData |
                                         Qt::ImhNoPredictiveText);
        form->addRow("Title", title);
        form->addRow("SSH user", user);
        form->addRow("Host and port", host);
        if (generate_key) form->addRow("Algorithm", algorithm);
        else algorithm->hide();
        form->addRow("Key passphrase", passphrase);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        form->addRow(buttons);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        if (dialog.exec() != QDialog::Accepted) return;
        const auto name = title->text().trimmed().toUtf8();
        if (name.isEmpty()) return rejectError(this, "Title required", "RequiredTitle");
        const auto account = user->text().toUtf8();
        const auto target = host->text().toUtf8();
        QByteArray password = passphrase->text().toUtf8();
        passphrase->setText({});
        QByteArray secret, public_key, fingerprint;
        QString error;
        beginProtectedWork();
        if (generate_key) {
            const auto choice = algorithm->currentIndex();
            const int sizes[] = {0, 3072, 4096, 256, 384, 521};
            error = workspace.generate(choice == 0 ? "ed25519" : choice < 3 ? "rsa" : "ecdsa",
                                       sizes[choice], password, secret, public_key);
        } else {
            QByteArray data;
            if (const char *failure = readPayload(file, data)) error = friendlyError(failure);
            else if (ssh::publicLine(data)) public_key = std::move(data);
            else {
                secret = std::move(data);
                error = workspace.derive(secret, password, public_key);
            }
        }
        if (error.isEmpty()) {
            if (!ssh::publicLine(public_key)) error = "OpenSSH did not return one public key.";
            else error = workspace.fingerprint(public_key, fingerprint);
        }
        QApplication::restoreOverrideCursor();
        if (!error.isEmpty()) {
            wipe(password);
            wipe(secret);
            QMessageBox::warning(this, "SSH key could not be saved", error);
            return;
        }
        SoluneEntry entry{};
        entry.kind = 2;
        entry.fields[Title] = span(name);
        entry.fields[Account] = span(account);
        entry.fields[Target] = span(target);
        entry.fields[PublicData] = span(public_key);
        entry.fields[Secret] = span(secret);
        if (!secret.isEmpty()) entry.fields[Auxiliary] = span(password);
        const auto summary = fingerprint.trimmed();
        entry.fields[Notes] = span(summary);
        uint64_t id{};
        const char *failure = solune_put(session_, &entry, &id);
        wipe(password);
        wipe(secret);
        if (failure) return rejectError(this, "Could not store SSH identity", failure);
        markDirty(true);
        rebuild(id);
    }

    void sshOperations() {
        if (!session_) return;
        QDialog dialog(this);
        dialog.setWindowTitle("SSH signing and agent");
        dialog.setMinimumWidth(510);
        auto *form = new QFormLayout(&dialog);
        auto *identity = new QComboBox;
        for (size_t index = 0; index < solune_count(session_); ++index) {
            SoluneEntry entry{};
            if (solune_at(session_, index, &entry) && entry.kind == 2 && entry.status == 0)
                identity->addItem(text(entry.fields[Title]), qulonglong(entry.id));
        }
        if (!identity->count()) {
            delete identity;
            QMessageBox::information(this, "SSH identities", "Import or generate an SSH key first.");
            return;
        }
        auto *operation = new QComboBox;
        operation->addItems({"Sign file", "Verify file signature", "Add to SSH agent",
                             "Remove from SSH agent", "Inspect fingerprint", "Inspect SSH certificate"});
        auto *name_space = new QLineEdit("file");
        auto *principal = new QLineEdit;
        auto *minutes = new QSpinBox;
        minutes->setRange(1, 1440);
        minutes->setValue(60);
        minutes->setSuffix(" minutes");
        auto *result = label({}, "Muted");
        result->setWordWrap(true);
        form->addRow("Identity", identity);
        form->addRow("Operation", operation);
        form->addRow("Signature namespace", name_space);
        form->addRow("Verification principal", principal);
        form->addRow("Agent lifetime", minutes);
        form->addRow(result);
        auto reconfigure = [&](int index) {
            form->setRowVisible(name_space, index <= 1);
            form->setRowVisible(principal, index == 1);
            form->setRowVisible(minutes, index == 2);
            result->clear();
        };
        connect(operation, &QComboBox::currentIndexChanged, &dialog, reconfigure);
        reconfigure(0);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
        auto *run = buttons->addButton("Run", QDialogButtonBox::ActionRole);
        form->addRow(buttons);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        connect(run, &QPushButton::clicked, &dialog, [&] {
            SoluneEntry entry{};
            if (!session_ || !solune_get(session_, identity->currentData().toULongLong(), &entry))
                return;
            const int mode = operation->currentIndex();
            const QString domain = name_space->text();
            QString input_path, signature_path;
            if (mode <= 1) {
                if (!QRegularExpression("^[a-zA-Z0-9_.@+-]{1,128}$").match(domain).hasMatch())
                    return rejectError(&dialog, "Invalid namespace", "Use a short ASCII namespace.");
                input_path = QFileDialog::getOpenFileName(&dialog, "Choose signed data");
                if (input_path.isEmpty()) return;
                signature_path = mode == 0
                    ? QFileDialog::getSaveFileName(&dialog, "Save SSH signature", input_path + ".sig")
                    : QFileDialog::getOpenFileName(&dialog, "Choose SSH signature");
                if (signature_path.isEmpty()) return;
            }
            QByteArray input, signature;
            if (mode <= 1) {
                if (const char *failure = readPayload(input_path, input))
                    return rejectError(&dialog, "Could not read file", failure);
                if (mode == 1) {
                    if (const char *failure = readPayload(signature_path, signature)) {
                        wipe(input);
                        return rejectError(&dialog, "Could not read signature", failure);
                    }
                }
            }
            const QByteArray public_key = exchange::cell(entry, PublicData);
            auto secret = exchange::cell(entry, Secret);
            auto password = exchange::cell(entry, Auxiliary);
            ssh::Workspace workspace(askpassProgram());
            QByteArray output;
            QString error;
            beginProtectedWork();
            if (mode == 2 && secret.isEmpty()) {
                error = "This operation needs a private key stored in the encrypted vault.";
            } else if (mode != 2 && (mode != 0 || secret.isEmpty()) && !ssh::publicLine(public_key)) {
                error = "This operation needs a public key.";
            } else if (mode == 0) {
                error = secret.isEmpty() ? workspace.signFromAgent(public_key, domain, input, output)
                                         : workspace.sign(secret, password, domain, input, output);
            } else if (mode == 1) {
                error = workspace.verify(public_key, domain, principal->text(), input, signature,
                                         output);
            } else if (mode == 2) {
                error = workspace.add(secret, password, minutes->value());
            } else if (mode == 3) {
                error = workspace.remove(public_key);
            } else if (mode == 4) error = workspace.fingerprint(public_key, output);
            else error = workspace.certificateDetails(public_key, output);
            QApplication::restoreOverrideCursor();
            wipe(secret);
            wipe(password);
            wipe(input);
            wipe(signature);
            if (!error.isEmpty()) {
                QMessageBox::warning(&dialog, "SSH operation failed", error);
                return;
            }
            if (mode == 0) {
                const auto path = QFile::encodeName(signature_path);
                if (const char *failure = solune_exchange_write(path.constData(), span(output)))
                    return rejectError(&dialog, "Could not save signature", failure);
                result->setText("SSH signature saved.");
            } else if (mode == 1) {
                result->setText("Valid SSH signature under the supplied key. " +
                                QString::fromUtf8(output).trimmed());
            } else if (mode == 2) result->setText("Identity added to the external SSH agent.");
            else if (mode == 3) result->setText("Identity removed from the external SSH agent.");
            else result->setText(QString::fromUtf8(output).trimmed());
            solune_touch(session_, entry.id);
            markDirty(true);
        });
        dialog.exec();
    }

    void sshAgentIdentity() {
        if (!session_) return;
        ssh::Workspace workspace(askpassProgram());
        QByteArray listing;
        const auto error = workspace.listAgent(listing);
        if (!error.isEmpty()) {
            QMessageBox::warning(this, "Could not list SSH agent identities", error);
            return;
        }
        QDialog dialog(this);
        dialog.setWindowTitle("Import SSH agent identity");
        dialog.setMinimumWidth(470);
        auto *form = new QFormLayout(&dialog);
        auto *choices = new QComboBox;
        for (const auto &key : listing.split(char(10))) {
            if (!ssh::publicLine(key)) continue;
            ssh::Workspace fingerprint_workspace(askpassProgram());
            QByteArray fingerprint;
            if (fingerprint_workspace.fingerprint(key + char(10), fingerprint).isEmpty())
                choices->addItem(QString::fromUtf8(fingerprint.trimmed()), key + char(10));
        }
        form->addRow("Public identity", choices);
        auto *title = new QLineEdit;
        form->addRow("Title", title);
        form->addRow(label("The private key stays with the external SSH agent or security device.",
                           "Muted"));
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        buttons->button(QDialogButtonBox::Ok)->setEnabled(choices->count());
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        form->addRow(buttons);
        if (dialog.exec() != QDialog::Accepted) return;
        SoluneEntry entry{};
        entry.kind = 2;
        const auto name = title->text().trimmed().toUtf8();
        const auto key = choices->currentData().toByteArray();
        const auto description = choices->currentText().toUtf8();
        entry.fields[Title] = span(name.isEmpty() ? description : name);
        entry.fields[PublicData] = span(key);
        entry.fields[Notes] = span(description);
        uint64_t id{};
        if (const char *failure = solune_put(session_, &entry, &id))
            return rejectError(this, "Could not store SSH agent identity", failure);
        static const QByteArray field("SSH signing source");
        const QByteArray source = key.startsWith("sk-") ? "Security device via SSH agent" :
                                                        "External SSH agent";
        if (const char *failure = solune_custom_set(session_, id, std::numeric_limits<size_t>::max(),
                                                   span(field), span(source), false))
            rejectError(this, "Identity saved without source label", failure);
        markDirty(true);
        rebuild(id);
    }

    void sshCertificate() {
        if (!session_) return;
        QDialog dialog(this);
        dialog.setWindowTitle("Issue OpenSSH certificate");
        dialog.setMinimumWidth(470);
        auto *form = new QFormLayout(&dialog);
        auto *ca = new QComboBox;
        auto *subject = new QComboBox;
        for (size_t index = 0; index < solune_count(session_); ++index) {
            SoluneEntry entry{};
            if (!solune_at(session_, index, &entry) || entry.kind != 2 || entry.status != 0 ||
                !solune_get(session_, entry.id, &entry)) continue;
            const auto title = text(entry.fields[Title]);
            if (entry.fields[Secret].length) ca->addItem(title, qulonglong(entry.id));
            if (entry.fields[PublicData].length) subject->addItem(title, qulonglong(entry.id));
        }
        form->addRow("Certification authority", ca);
        form->addRow("Subject public key", subject);
        auto *identity = new QLineEdit;
        form->addRow("Certificate identifier", identity);
        auto *principals = new QLineEdit;
        principals->setPlaceholderText("Separate with commas");
        form->addRow("Authorized principals", principals);
        auto *days = new QSpinBox;
        days->setRange(1, 3650);
        days->setValue(30);
        form->addRow("Validity in days", days);
        auto *host = new QCheckBox("Host certificate");
        form->addRow(host);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        buttons->button(QDialogButtonBox::Ok)->setEnabled(ca->count() && subject->count());
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        form->addRow(buttons);
        if (dialog.exec() != QDialog::Accepted) return;
        const auto authority_id = ca->currentData().toULongLong();
        const auto subject_id = subject->currentData().toULongLong();
        if (authority_id == subject_id)
            return rejectError(this, "Choose distinct SSH keys", "The CA and subject must differ.");
        SoluneEntry authority{}, subject_entry{};
        if (!solune_get(session_, authority_id, &authority) ||
            !solune_get(session_, subject_id, &subject_entry)) return;
        auto secret = exchange::cell(authority, Secret);
        auto password = exchange::cell(authority, Auxiliary);
        const auto public_key = exchange::cell(subject_entry, PublicData);
        if (!ssh::publicLine(public_key)) {
            wipe(secret);
            wipe(password);
            return rejectError(this, "Invalid subject", "A single OpenSSH public key is required.");
        }
        QByteArray certificate;
        ssh::Workspace workspace(askpassProgram());
        beginProtectedWork();
        auto error = workspace.issueCertificate(secret, password, public_key, identity->text(),
                                                 principals->text(), host->isChecked(), days->value(),
                                                 certificate);
        QApplication::restoreOverrideCursor();
        wipe(secret);
        wipe(password);
        if (!error.isEmpty()) {
            QMessageBox::warning(this, "Could not issue SSH certificate", error);
            return;
        }
        SoluneEntry entry{};
        entry.kind = 2;
        entry.expiration = QDateTime::currentDateTime().addDays(days->value()).toSecsSinceEpoch();
        const auto title = (identity->text() + " · SSH certificate").toUtf8();
        entry.fields[Title] = span(title);
        entry.fields[Account] = subject_entry.fields[Account];
        entry.fields[Target] = subject_entry.fields[Target];
        entry.fields[PublicData] = span(certificate);
        uint64_t id{};
        if (const char *failure = solune_put(session_, &entry, &id))
            return rejectError(this, "Could not store SSH certificate", failure);
        markDirty(true);
        rebuild(id);
    }

    void signingIdentity(bool generate_key) {
        if (!session_) return;
        QString filename;
        if (!generate_key) {
            filename = QFileDialog::getOpenFileName(this, "Import signing key or certificate",
                {}, "Keys and certificates (*.pem *.key *.cer *.crt *.der *.p12 *.pfx);;All files (*)");
            if (filename.isEmpty()) return;
        }
        QDialog dialog(this);
        dialog.setWindowTitle(generate_key ? "Generate OpenSSL signing key" :
                                           "Import signing key or certificate");
        dialog.setMinimumWidth(440);
        auto *form = new QFormLayout(&dialog);
        auto *title = new QLineEdit(generate_key ? QString{} : QFileInfo(filename).fileName());
        auto *algorithm = new QComboBox(&dialog);
        if (generate_key) {
            const char *names[] = {"Ed25519", "ECDSA P-256", "RSA 3072", "ML-DSA-65"};
            for (uint8_t code = 0; code < 4; ++code)
                if (solune_signing_available(code)) algorithm->addItem(names[code], int(code));
            if (!algorithm->count())
                return rejectError(this, "No signing algorithms available", "OpenSSLProviderUnavailable");
        } else algorithm->hide();
        auto *passphrase = new QLineEdit;
        passphrase->setEchoMode(QLineEdit::Password);
        passphrase->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhSensitiveData |
                                         Qt::ImhNoPredictiveText);
        passphrase->setMaxLength(1024);
        form->addRow("Title", title);
        if (generate_key) form->addRow("Algorithm", algorithm);
        form->addRow("Key passphrase", passphrase);
        form->addRow(label("Conventional signatures use OpenSSL EVP.", "Muted"));
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        form->addRow(buttons);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        if (dialog.exec() != QDialog::Accepted) return;
        const auto name = title->text().trimmed().toUtf8();
        if (name.isEmpty()) return rejectError(this, "Title required", "RequiredTitle");
        auto password = passphrase->text().toUtf8();
        passphrase->setText({});
        QByteArray source;
        const char *error = nullptr;
        if (!generate_key) error = readPayload(filename, source);
        uint64_t id{};
        if (!error) {
            beginProtectedWork();
            error = generate_key
                ? solune_signing_create(session_, uint8_t(algorithm->currentData().toInt()),
                                        span(name), span(password), &id)
                : solune_signing_import(session_, span(name), span(password), span(source), &id);
            QApplication::restoreOverrideCursor();
        }
        wipe(password);
        wipe(source);
        if (error) return rejectError(this, "Could not store signing identity", error);
        markDirty(true);
        rebuild(id);
    }

    void signingOperations() {
        if (!session_) return;
        QDialog dialog(this);
        dialog.setWindowTitle("OpenSSL signatures and certificates");
        dialog.setMinimumWidth(510);
        auto *form = new QFormLayout(&dialog);
        auto *identity = new QComboBox;
        for (size_t index = 0; index < solune_count(session_); ++index) {
            SoluneEntry entry{};
            if (solune_at(session_, index, &entry) && (entry.kind == 4 || entry.kind == 11) &&
                entry.status == 0) identity->addItem(text(entry.fields[Title]), qulonglong(entry.id));
        }
        if (!identity->count()) {
            delete identity;
            QMessageBox::information(this, "Signing identities", "Import or generate a signing key first.");
            return;
        }
        auto *operation = new QComboBox;
        operation->addItems({"Sign text", "Sign a file", "Verify text signature",
                             "Verify file signature", "Create a self-signed certificate",
                             "Create a certificate signing request", "Inspect certificate",
                             "Export certificate as DER", "Export PKCS#12 identity"});
        form->addRow("Identity", identity);
        form->addRow("Operation", operation);
        auto *result = label({}, "Muted");
        result->setWordWrap(true);
        form->addRow(result);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
        auto *run = buttons->addButton("Run", QDialogButtonBox::ActionRole);
        form->addRow(buttons);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        connect(run, &QPushButton::clicked, &dialog, [&] {
            SoluneEntry selected_key{};
            if (!session_ || !solune_get(session_, identity->currentData().toULongLong(),
                                          &selected_key)) return;
            const int mode = operation->currentIndex();
            const uint8_t codes[] = {0, 0, 1, 1, 2, 3, 4, 5, 6};
            QByteArray data, signature;
            uint32_t days = 365;
            const char *error = nullptr;
            if (mode == 0 || mode == 2) {
                bool ok = false;
                data = QInputDialog::getMultiLineText(&dialog, "OpenSSL signature", "Text", {}, &ok)
                    .toUtf8();
                if (!ok) return wipe(data);
            } else if (mode == 1 || mode == 3) {
                const auto filename = QFileDialog::getOpenFileName(&dialog, "Choose signed data");
                if (filename.isEmpty()) return;
                error = readPayload(filename, data);
            } else if (mode == 4 || mode == 5 || (mode == 8 && selected_key.kind != 11)) {
                bool ok = false;
                data = QInputDialog::getText(&dialog, "Certificate common name", "Common name",
                                            QLineEdit::Normal, {}, &ok).toUtf8();
                if (!ok) return;
                if (mode == 4 || mode == 8) {
                    days = uint32_t(QInputDialog::getInt(&dialog, "Certificate validity",
                                                         "Days", 365, 1, 3650, 1, &ok));
                    if (!ok) return;
                }
            }
            if (mode == 8) {
                bool ok = false;
                signature = QInputDialog::getText(&dialog, "Export PKCS#12 identity",
                    "Protect the exported key and leaf certificate with a new passphrase.",
                    QLineEdit::Password, {}, &ok).toUtf8();
                if (!ok) return wipe(signature);
            }
            if (!error && (mode == 2 || mode == 3)) {
                const auto filename = QFileDialog::getOpenFileName(&dialog, "Choose detached signature");
                if (filename.isEmpty()) return wipe(data);
                error = readPayload(filename, signature);
            }
            SoluneBytes output{};
            bool valid = false;
            if (!error) {
                beginProtectedWork();
                error = solune_signing_run(session_, selected_key.id, codes[mode], span(data),
                                           span(signature), days, &output, &valid);
                QApplication::restoreOverrideCursor();
            }
            wipe(data);
            wipe(signature);
            if (error) return rejectError(&dialog, "OpenSSL operation failed", error);
            if (mode == 2 || mode == 3) {
                result->setText(valid ?
                    "Valid OpenSSL signature under the selected key. Public-key fingerprint " +
                    text(selected_key.fields[Target]) + ". Identity trust has not been established." :
                    "The signature does not validate under the selected key.");
            } else if (mode == 6) {
                result->setText(text(output));
            } else {
                QString suggestion = mode <= 1 ? "signature.bin" : mode == 4 ? "certificate.pem" :
                    mode == 5 ? "request.pem" : mode == 8 ? "identity.p12" : "certificate.der";
                const auto filename = QFile::encodeName(
                    QFileDialog::getSaveFileName(&dialog, "Save OpenSSL output", suggestion));
                if (!filename.isEmpty()) {
                    error = solune_exchange_write(filename.constData(), output);
                    if (!error) result->setText("OpenSSL output saved.");
                }
                if (mode == 4 && !error && QMessageBox::question(&dialog, "Store certificate",
                    "Add this self-signed certificate to the vault?") == QMessageBox::Yes) {
                    const auto title = (text(selected_key.fields[Title]) + " · certificate").toUtf8();
                    uint64_t id = 0;
                    error = solune_signing_import(session_, span(title), {}, output, &id);
                    if (!error) rebuild(id);
                }
            }
            solune_exchange_free(output);
            if (error) return rejectError(&dialog, "Could not save output", error);
            solune_touch(session_, selected_key.id);
            markDirty(true);
        });
        dialog.exec();
    }

    QTreeWidgetItem *node(QTreeWidgetItem *parent, const QString &name, int filter,
                          const QString &folder = {}) {
        auto *item = parent ? new QTreeWidgetItem(parent) : new QTreeWidgetItem(navigation_);
        item->setText(0, name);
        item->setData(0, entryFilterRole, filter);
        item->setData(0, folderRole, folder);
        return item;
    }

    void rebuild(uint64_t select = 0) {
        if (!session_) return;
        const int active = filter_->filter;
        const QString folder = filter_->folder;
        QSignalBlocker block(navigation_);
        QSignalBlocker block_selection(list_->selectionModel());
        navigation_->clear();
        auto *all = node(nullptr, "All credentials", All);
        auto *favorite = node(nullptr, "Favorites", Favorites);
        auto *recent = node(nullptr, "Recently used", Recent);
        auto *expiring = node(nullptr, "Expiring", Expiring);
        auto *duplicates = node(nullptr, "Duplicates", Duplicates);
        auto *type_root = node(nullptr, "Categories", All);
        auto *folder_root = node(nullptr, "Folders", All);
        auto *archived = node(nullptr, "Archive", Archive);
        auto *trash = node(nullptr, "Recycle bin", Trash);
        QTreeWidgetItem *active_item = all;
        if (active == Favorites) active_item = favorite;
        if (active == Recent) active_item = recent;
        if (active == Expiring) active_item = expiring;
        if (active == Duplicates) active_item = duplicates;
        if (active == Archive) active_item = archived;
        if (active == Trash) active_item = trash;

        std::array<int, types.size()> counts{};
        QHash<QString, size_t> seen;
        QHash<QString, QTreeWidgetItem *> folders;
        QHash<uint64_t, QString> custom_search;
        for (size_t index = 0; index < solune_custom_count(session_); ++index) {
            uint64_t owner{};
            SoluneBytes name{}, value{};
            bool sensitive{};
            if (solune_custom_at(session_, index, &owner, &name, &value, &sensitive, false)
                && !sensitive && custom_search[owner].size() < 4096)
                custom_search[owner] += "\n" + text(name) + "\n" + text(value).left(256);
        }
        QHash<uint64_t, QIcon> custom_icons;
        for (size_t index = 0; index < solune_attachment_count(session_); ++index) {
            uint64_t owner{};
            SoluneBytes name{}, value{};
            if (!solune_attachment_data(session_, index, &owner, &name, &value) ||
                text(name) != "keepass-icon.png" || value.length == 0 || value.length > 1024 * 1024)
                continue;
            auto data = QByteArray::fromRawData(reinterpret_cast<const char *>(value.pointer),
                                                qsizetype(value.length));
            QBuffer buffer(&data);
            buffer.open(QIODevice::ReadOnly);
            QImageReader reader(&buffer, "png");
            const auto size = reader.size();
            if (!size.isValid() || size.width() > 512 || size.height() > 512) continue;
            reader.setScaledSize(size.scaled(24, 24, Qt::KeepAspectRatio));
            const auto image = reader.read();
            if (!image.isNull()) custom_icons.insert(owner, QIcon(QPixmap::fromImage(image)));
        }
        const auto count = solune_count(session_);
        static const auto search_types = [] {
            std::array<QString, types.size()> result;
            for (size_t kind = 0; kind < types.size(); ++kind)
                result[kind] = QString::fromLatin1(types[kind].name).toCaseFolded();
            return result;
        }();
        std::vector<CatalogRow> rows;
        rows.reserve(count);
        seen.reserve(qsizetype(count));
        for (size_t index = 0; index < count; ++index) {
            SoluneEntry entry{};
            if (!solune_at(session_, index, &entry)) continue;
            CatalogRow row{
                text(entry.fields[Title]), {}, text(entry.fields[Folder]),
                custom_icons.value(entry.id, typeIcon(entry.kind)), entry.id, entry.accessed,
                entry.expiration, entry.kind, entry.status, bool(entry.favorite),
            };
            const auto title_key = row.title.toCaseFolded();
            const auto account = text(entry.fields[Account]).toCaseFolded();
            const auto target = text(entry.fields[Target]).toCaseFolded();
            if (entry.status == 0) {
                ++counts[entry.kind];
                const QString identity = QChar(entry.kind + 1) % title_key % QChar(u'\0') %
                    account % QChar(u'\0') % target;
                const auto duplicate = seen.tryEmplace(identity, rows.size());
                if (!duplicate.inserted) {
                    rows[duplicate.iterator.value()].duplicate = true;
                    row.duplicate = true;
                }
                if (!row.folder.isEmpty() && !folders.contains(row.folder)) {
                    QString path;
                    auto *parent = folder_root;
                    for (const auto &part : row.folder.split(QChar(47))) {
                        if (!path.isEmpty()) path += QChar(47);
                        path += part;
                        auto *existing = folders.value(path);
                        if (!existing) {
                            existing = node(parent, part, FolderFilter, path);
                            folders.insert(path, existing);
                        }
                        parent = existing;
                        if (active == FolderFilter && folder == path) active_item = parent;
                    }
                }
            }
            const QChar linebreak(u'\n');
            row.search = title_key % linebreak % account % linebreak % target % linebreak %
                text(entry.fields[PublicData]).left(4096).toCaseFolded() % linebreak %
                row.folder.toCaseFolded() % linebreak % text(entry.fields[Tags]).toCaseFolded() %
                linebreak % search_types[entry.kind] %
                custom_search.value(entry.id).toCaseFolded();
            rows.push_back(std::move(row));
        }
        for (size_t index = 0; index < types.size(); ++index) {
            if (counts[index] == 0) continue;
            auto *item = node(type_root, types[index].name, FirstType + int(index));
            item->setIcon(0, typeIcon(index));
            if (active == FirstType + int(index)) active_item = item;
        }
        navigation_->setCurrentItem(active_item);
        filter_->filter = active_item->data(0, entryFilterRole).toInt();
        filter_->folder = active_item->data(0, folderRole).toString();
        type_root->setExpanded(true);
        if (!folders.isEmpty()) folder_root->setExpanded(true);
        for (auto *ancestor = active_item->parent(); ancestor; ancestor = ancestor->parent())
            ancestor->setExpanded(true);
        filter_->updateTime();
        seen.clear();
        items_->replace(std::move(rows));
        if (select) {
            const auto index = filter_->mapFromSource(items_->find(select));
            if (index.isValid()) {
                list_->setCurrentIndex(index);
                list_->scrollTo(index);
            }
        }
        updateCount();
        inspect();
    }

    QIcon typeIcon(size_t index) const {
        if (!type_icons_[index].isNull()) return type_icons_[index];
        QPixmap pixmap(24, 24);
        pixmap.fill(Qt::transparent);
        QPainter painter(&pixmap);
        painter.setRenderHint(QPainter::Antialiasing);
        static const QColor hues[] = {"#7866b5", "#247d86", "#946028", "#a34e70"};
        painter.setPen(Qt::NoPen);
        painter.setBrush(hues[index % 4]);
        painter.drawRoundedRect(QRectF(2, 2, 20, 20), 6, 6);
        painter.setPen(Qt::white);
        auto font = painter.font();
        font.setPixelSize(13);
        font.setBold(true);
        painter.setFont(font);
        painter.drawText(pixmap.rect(), Qt::AlignCenter, types[index].symbol);
        type_icons_[index] = QIcon(pixmap);
        return type_icons_[index];
    }

    uint64_t selectedId() const {
        const auto index = list_->currentIndex();
        return index.isValid() ? index.siblingAtColumn(0).data(idRole).toULongLong() : 0;
    }

    bool selected(SoluneEntry &entry) const {
        return session_ && solune_get(session_, selectedId(), &entry);
    }

    void updateCount() {
        const auto rows = filter_->rowCount();
        visible_count_->setText(rows == 1 ? "1 credential" : QString::number(rows) + " credentials");
    }

    void edit(bool create) {
        if (!session_) return;
        SoluneEntry entry{};
        QByteArray folder;
        if (create) {
            if (filter_->filter == FolderFilter) {
                folder = filter_->folder.toUtf8();
                entry.fields[Folder] = span(folder);
            }
            if (filter_->filter >= FirstType) entry.kind = uint8_t(filter_->filter - FirstType);
        } else if (!selected(entry)) return;
        conceal();
        EntryDialog dialog(this, session_, entry);
        if (dialog.exec() != QDialog::Accepted) return;
        markDirty(true);
        rebuild(dialog.id());
    }

    void clearFields() {
        conceal();
        reveal_buttons_.clear();
        while (auto *item = fields_->takeAt(0)) {
            if (auto *widget = item->widget()) delete widget;
            delete item;
        }
    }

    void inspect() {
        clearFields();
        SoluneEntry entry{};
        const bool found = selected(entry);
        edit_action_->setEnabled(found);
        if (!found) {
            if (transition_target_ == inspector_title_) stopTransition();
            inspected_id_ = 0;
            inspector_title_->setText("Select a credential");
            inspector_kind_->clear();
            return;
        }
        const auto &type = types[entry.kind];
        inspector_title_->setText(text(entry.fields[Title]));
        if (inspected_id_ != entry.id) animateHeading(inspector_title_);
        inspected_id_ = entry.id;
        inspector_kind_->setText(type.name);
        const std::array<const char *, 9> names{"Title", type.account, type.target, type.publicData,
            "Folder", "Tags", type.secret, type.auxiliary, "Private notes"};
        for (int index = Account; index <= Notes; ++index) {
            if (!entry.fields[index].length) continue;
            const bool secret = index >= Secret &&
                !(index == Auxiliary && (entry.kind == 5 || entry.kind == 6));
            auto *card = new QWidget;
            card->setObjectName("FieldCard");
            auto *row = new QHBoxLayout(card);
            auto *description = new QVBoxLayout;
            const QString title = *names[index] ? QString(names[index]) : "Additional field";
            description->addWidget(label(title, "Muted"));
            auto *value = label(secret ? "••••••••••" : text(entry.fields[index]), "FieldValue");
            value->setWordWrap(true);
            value->setMaximumWidth(345);
            description->addWidget(value);
            row->addLayout(description, 1);
            if (secret) {
                auto *reveal = new QPushButton("Reveal");
                reveal->setAccessibleName("Reveal " + title);
                reveal_buttons_.insert(index, reveal);
                connect(reveal, &QPushButton::clicked, this, [this, value, index] {
                    if (reveals_.contains(index)) {
                        hideValue(index);
                        return;
                    }
                    SoluneEntry current{};
                    if (!selected(current)) return;
                    value->setText(text(current.fields[index]));
                    reveals_.insert(index, value);
                    reveal_buttons_.value(index)->setText("Conceal");
                    reveal_timer_.start(conceal_seconds_ * 1000);
                    solune_touch(session_, current.id);
                    markDirty(true);
                });
                row->addWidget(reveal);
            }
            auto *copy = new QPushButton("Copy");
            copy->setAccessibleName("Copy " + title);
            connect(copy, &QPushButton::clicked, this, [this, index] { copyField(index); });
            row->addWidget(copy);
            fields_->addWidget(card);
        }
        if (entry.kind == 5 || entry.kind == 6) {
            auto *code = new QPushButton(entry.kind == 5 ? "Copy current code" : "Copy next code");
            connect(code, &QPushButton::clicked, this, [this] { copyOtp(); });
            fields_->addWidget(code);
        }
        if (entry.expiration) {
            fields_->addWidget(label("Expires " + QDateTime::fromSecsSinceEpoch(entry.expiration)
                                      .toString("yyyy-MM-dd HH:mm"), "Muted"));
        }
        showCustomFields(entry);
        showAttachments(entry);
        auto *actions = new QWidget;
        auto *row = new QHBoxLayout(actions);
        row->setContentsMargins(0, 4, 0, 0);
        auto *edit_button = new QPushButton("Edit…");
        auto *more = new QToolButton;
        more->setText("Organize");
        more->setPopupMode(QToolButton::InstantPopup);
        auto *menu = new QMenu(more);
        addStatusActions(*menu, entry);
        menu->addAction("Entry history…", this, [this, id = entry.id] { showHistory(id); });
        menu->addAction("Add custom field…", this, [this, id = entry.id] {
            editCustom(id, std::numeric_limits<size_t>::max());
        });
        if (entry.kind == 2 || entry.kind == 3 || entry.kind == 4 || entry.kind == 11) {
            if (entry.fields[PublicData].length)
                menu->addAction(entry.kind == 2 ? "Export authorized key…" : "Export public material…",
                    this, [this, id = entry.id] { exportIdentity(id, false); });
            if (entry.fields[Secret].length)
                menu->addAction("Export stored private material…", this,
                    [this, id = entry.id] { exportIdentity(id, true); });
            fields_->addWidget(label(entry.fields[Secret].length
                ? "Private material stored in this encrypted vault" : "Public material only", "Muted"));
        }
        if (entry.kind == 3) {
            menu->addAction("Inspect OpenPGP key…", this,
                            [this, id = entry.id] { inspectOpenPgp(id); });
            if (entry.fields[Secret].length)
                menu->addAction("Manage OpenPGP key…", this,
                                [this, id = entry.id] { manageOpenPgp(id); });
            menu->addAction("Certify OpenPGP key…", this,
                            [this, id = entry.id] { certifyOpenPgp(id); });
        }
        if (entry.kind == 12)
            menu->addAction("Generate one-time pad…", this,
                            [this, id = entry.id] { generatePad(id); });
        more->setMenu(menu);
        row->addWidget(edit_button);
        row->addWidget(more);
        auto *attach = new QPushButton("Attach file…");
        connect(attach, &QPushButton::clicked, this, [this, id = entry.id] {
            const QString file = QFileDialog::getOpenFileName(this, "Attach file");
            if (file.isEmpty() || !session_) return;
            const auto path = QFile::encodeName(file);
            const auto name = QFileInfo(file).fileName().toUtf8();
            if (const char *error = solune_attach(session_, id, span(name), path.constData()))
                return rejectError(this, "Could not attach file", error);
            markDirty(true);
            QTimer::singleShot(0, this, [this] { inspect(); });
        });
        row->addWidget(attach);
        row->addStretch();
        connect(edit_button, &QPushButton::clicked, this, [this] { edit(false); });
        fields_->addWidget(actions);
    }

    void showAttachments(const SoluneEntry &entry) {
        bool first = true;
        for (size_t index = 0; index < solune_attachment_count(session_); ++index) {
            SoluneBytes name{};
            size_t size{};
            if (!solune_attachment_at(session_, entry.id, index, &name, &size)) continue;
            if (first) fields_->addWidget(label("Attachments", "Muted"));
            first = false;
            const auto filename = text(name);
            auto *item = new QWidget;
            auto *row = new QHBoxLayout(item);
            row->setContentsMargins(0, 0, 0, 0);
            auto *description = label(filename + " · " +
                QLocale().formattedDataSize(qint64(size)));
            description->setWordWrap(true);
            row->addWidget(description, 1);
            auto *save_file = new QPushButton("Export…");
            connect(save_file, &QPushButton::clicked, this, [this, filename, id = entry.id, index] {
                if (QMessageBox::warning(this, "Export attachment",
                        "Write a plaintext copy of this attachment?",
                        QMessageBox::Save | QMessageBox::Cancel) != QMessageBox::Save) return;
                const auto path = QFile::encodeName(
                    QFileDialog::getSaveFileName(this, "Export attachment", filename));
                if (path.isEmpty() || !session_) return;
                if (const char *error = solune_extract(session_, id, index, path.constData()))
                    rejectError(this, "Could not export attachment", error);
            });
            row->addWidget(save_file);
            auto *remove_file = new QPushButton("Remove");
            connect(remove_file, &QPushButton::clicked, this, [this, id = entry.id, index] {
                if (QMessageBox::question(this, "Remove attachment", "Remove this attachment?")
                    != QMessageBox::Yes || !session_) return;
                if (const char *error = solune_detach(session_, id, index))
                    return rejectError(this, "Could not remove attachment", error);
                markDirty(true);
                QTimer::singleShot(0, this, [this] { inspect(); });
            });
            row->addWidget(remove_file);
            fields_->addWidget(item);
        }
    }

    void showCustomFields(const SoluneEntry &entry) {
        bool first = true;
        for (size_t index = 0; index < solune_custom_count(session_); ++index) {
            uint64_t owner{};
            SoluneBytes name{}, value{};
            bool sensitive{};
            if (!solune_custom_at(session_, index, &owner, &name, &value, &sensitive, false) ||
                owner != entry.id) continue;
            if (first) fields_->addWidget(label("Custom fields", "Muted"));
            first = false;
            auto *card = new QWidget;
            card->setObjectName("FieldCard");
            auto *layout = new QHBoxLayout(card);
            auto *body = new QVBoxLayout;
            const auto field_name = text(name);
            body->addWidget(label(field_name, "Muted"));
            auto *item = label(sensitive ? "••••••••••" : text(value), "FieldValue");
            item->setWordWrap(true);
            body->addWidget(item);
            layout->addLayout(body, 1);
            const int reveal_id = 100 + int(index);
            if (sensitive) {
                auto *reveal = new QPushButton("Reveal");
                reveal->setAccessibleName("Reveal " + field_name);
                reveal_buttons_.insert(reveal_id, reveal);
                connect(reveal, &QPushButton::clicked, this, [this, owner, index, item, reveal_id] {
                    if (reveals_.contains(reveal_id)) return hideValue(reveal_id);
                    uint64_t located{};
                    SoluneBytes title{}, data{};
                    bool protected_value{};
                    if (!session_ || !solune_custom_at(session_, index, &located, &title, &data,
                                                       &protected_value, true) || located != owner)
                        return;
                    item->setText(text(data));
                    reveals_.insert(reveal_id, item);
                    reveal_buttons_.value(reveal_id)->setText("Conceal");
                    reveal_timer_.start(conceal_seconds_ * 1000);
                    solune_touch(session_, owner);
                    markDirty(true);
                });
                layout->addWidget(reveal);
            }
            auto *copy = new QPushButton("Copy");
            copy->setAccessibleName("Copy " + field_name);
            connect(copy, &QPushButton::clicked, this, [this, owner, index] {
                uint64_t located{};
                SoluneBytes title{}, data{};
                bool protected_value{};
                if (!session_ || !solune_custom_at(session_, index, &located, &title, &data,
                                                   &protected_value, true) || located != owner)
                    return;
                clipboard_.copy(text(data), clipboard_seconds_);
                solune_touch(session_, owner);
                markDirty(true);
            });
            layout->addWidget(copy);
            auto *edit = new QPushButton("Edit…");
            connect(edit, &QPushButton::clicked, this, [this, owner, index] { editCustom(owner, index); });
            layout->addWidget(edit);
            fields_->addWidget(card);
        }
    }

    void editCustom(uint64_t owner, size_t index) {
        if (!session_) return;
        const bool create = index == std::numeric_limits<size_t>::max();
        uint64_t located{};
        SoluneBytes old_name{}, old_value{};
        bool sensitive = true;
        if (!create && (!solune_custom_at(session_, index, &located, &old_name, &old_value,
                                         &sensitive, false) || located != owner)) return;
        QDialog dialog(this);
        dialog.setWindowTitle(create ? "Add custom field" : "Edit custom field");
        dialog.setMinimumWidth(465);
        auto *form = new QFormLayout(&dialog);
        auto *name = new QLineEdit(text(old_name));
        name->setMaxLength(256);
        auto *masked = new QCheckBox("Conceal value and exclude from search");
        masked->setChecked(sensitive);
        auto *replace = new QCheckBox("Replace value");
        replace->setChecked(create || !sensitive);
        auto *value = new QPlainTextEdit;
        value->setUndoRedoEnabled(false);
        value->setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
        if (!sensitive) value->setPlainText(text(old_value));
        value->setVisible(replace->isChecked());
        connect(replace, &QCheckBox::toggled, value, &QWidget::setVisible);
        form->addRow("Field name", name);
        form->addRow(masked);
        form->addRow(replace);
        form->addRow(value);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
        if (!create) {
            auto *remove = buttons->addButton("Remove field", QDialogButtonBox::DestructiveRole);
            connect(remove, &QPushButton::clicked, &dialog, [&] {
                if (QMessageBox::question(&dialog, "Remove custom field", "Remove this field?")
                    != QMessageBox::Yes) return;
                if (const char *error = solune_custom_remove(session_, owner, index))
                    return rejectError(&dialog, "Could not remove custom field", error);
                markDirty(true);
                dialog.reject();
                QTimer::singleShot(0, this, [this, owner] { rebuild(owner); });
            });
        }
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        form->addRow(buttons);
        if (dialog.exec() != QDialog::Accepted) {
            value->clear();
            return;
        }
        if (!session_) return;
        const auto updated_name = name->text().toUtf8();
        QByteArray updated_value;
        if (replace->isChecked()) updated_value = value->toPlainText().toUtf8();
        else if (!create && !solune_custom_at(session_, index, &located, &old_name, &old_value,
                                             &sensitive, true)) return;
        value->clear();
        const auto data = replace->isChecked() ? span(updated_value) : old_value;
        const char *error = solune_custom_set(session_, owner, index, span(updated_name), data,
                                              masked->isChecked());
        wipe(updated_value);
        if (error) return rejectError(this, "Could not store custom field", error);
        markDirty(true);
        QTimer::singleShot(0, this, [this, owner] { rebuild(owner); });
    }

    void showHistory(uint64_t id) {
        if (!session_) return;
        QDialog dialog(this);
        dialog.setWindowTitle("Entry history");
        dialog.setMinimumWidth(485);
        auto *layout = new QVBoxLayout(&dialog);
        layout->addWidget(label("Entry history", "Heading"));
        auto *list = new QListWidget;
        layout->addWidget(list);
        for (size_t cursor = solune_history_count(session_); cursor > 0; --cursor) {
            const size_t index = cursor - 1;
            SoluneEntry revision{};
            if (!solune_history_at(session_, id, index, &revision, false)) continue;
            auto *item = new QListWidgetItem(
                QDateTime::fromSecsSinceEpoch(revision.modified).toString("yyyy-MM-dd HH:mm:ss") +
                "  ·  " + text(revision.fields[Title]), list);
            item->setData(Qt::UserRole, qulonglong(index));
        }
        if (!list->count()) layout->addWidget(label("No saved revisions", "Muted"));
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
        auto *restore = buttons->addButton("Restore selected", QDialogButtonBox::ActionRole);
        auto *clear = buttons->addButton("Clear history", QDialogButtonBox::ActionRole);
        restore->setEnabled(false);
        clear->setEnabled(list->count());
        connect(list, &QListWidget::currentItemChanged, &dialog,
                [restore](QListWidgetItem *item) { restore->setEnabled(item); });
        connect(restore, &QPushButton::clicked, &dialog, [&] {
            if (!session_ || !list->currentItem()) return;
            const auto index = list->currentItem()->data(Qt::UserRole).toULongLong();
            if (const char *error = solune_history_restore(session_, id, size_t(index)))
                return rejectError(&dialog, "Could not restore revision", error);
            markDirty(true);
            dialog.accept();
            rebuild(id);
        });
        connect(clear, &QPushButton::clicked, &dialog, [&] {
            if (!session_ || QMessageBox::question(&dialog, "Clear entry history",
                "Remove older revisions from this vault? Encrypted backups may retain them.")
                != QMessageBox::Yes) return;
            solune_history_clear(session_, id);
            markDirty(true);
            dialog.accept();
        });
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        dialog.exec();
    }

    void exportIdentity(uint64_t id, bool secret) {
        SoluneEntry entry{};
        if (!session_ || !solune_get(session_, id, &entry)) return;
        if (secret && QMessageBox::warning(this, "Export private material",
            "The exported key will be outside the vault. Its original key passphrase, "
            "if any, is retained.", QMessageBox::Save | QMessageBox::Cancel) != QMessageBox::Save)
            return;
        const QString suggestion = entry.kind == 2 ? (secret ? "identity" : "identity.pub") :
                                   entry.kind == 3 ? "identity.asc" : "identity.pem";
        QString selected_format;
        const QString filters = entry.kind == 3 ?
            "ASCII armor (*.asc);;OpenPGP binary (*.pgp)" : QString{};
        const auto target = QFileDialog::getSaveFileName(this, "Export identity material",
                                                         suggestion, filters, &selected_format);
        if (target.isEmpty()) return;
        const auto path = QFile::encodeName(target);
        const auto material = entry.fields[secret ? Secret : PublicData];
        if (entry.kind == 3 && selected_format.startsWith("OpenPGP binary")) {
            openpgp::Engine engine;
            auto armor = exchange::cell(entry, secret ? Secret : PublicData);
            QByteArray binary;
            const auto error = engine.run({"--dearmor"}, armor, binary);
            wipe(armor);
            if (!error.isEmpty()) {
                wipe(binary);
                QMessageBox::warning(this, "Could not export OpenPGP key", error);
                return;
            }
            const char *failure = solune_exchange_write(path.constData(), span(binary));
            wipe(binary);
            if (failure) return rejectError(this, "Could not export identity", failure);
        } else if (const char *error = solune_exchange_write(path.constData(), material)) {
            return rejectError(this, "Could not export identity", error);
        }
        statusBar()->showMessage("Identity material exported", 5000);
    }

    void generatePad(uint64_t id) {
        if (!session_) return;
        if (QMessageBox::question(this, "One-time pad",
            "Generate message-length material with the operating system's secure random source. "
            "Distribute it securely and independently from the ciphertext. Use each byte at "
            "most once. Solune stores the material as an encrypted attachment and does not "
            "track whether it has been used. Information-theoretic security requires truly "
            "uniform, independent key material.") != QMessageBox::Yes) return;
        bool confirmed = false;
        const int length = QInputDialog::getInt(this, "One-time pad length", "Message bytes",
                                               1024, 1, 32 * 1024 * 1024, 1, &confirmed);
        if (!confirmed) return;
        if (const char *error = solune_pad(session_, id, size_t(length)))
            return rejectError(this, "Could not generate one-time pad", error);
        markDirty(true);
        QTimer::singleShot(0, this, [this] { inspect(); });
    }

    void addStatusActions(QMenu &menu, const SoluneEntry &entry) {
        const auto id = entry.id;
        if (entry.status == 0) {
            menu.addAction(entry.favorite ? "Remove favorite" : "Add to favorites", this,
                [this, id] {
                    SoluneEntry current{};
                    if (!session_ || !solune_get(session_, id, &current)) return;
                    current.favorite = !current.favorite;
                    uint64_t result{};
                    if (const char *error = solune_put(session_, &current, &result))
                        return rejectError(this, "Could not update favorite", error);
                    markDirty(true);
                    QTimer::singleShot(0, this, [this, id] { rebuild(id); });
                });
            menu.addAction("Archive", this, [this, id] { changeStatus(id, 1); });
        }
        if (entry.status != 0)
            menu.addAction("Restore", this, [this, id] { changeStatus(id, 0); });
        if (entry.status != 2)
            menu.addAction("Move to recycle bin", this, [this, id] { changeStatus(id, 2); });
        else menu.addAction("Permanently delete…", this, [this, id] {
            if (QMessageBox::question(this, "Permanently delete credential",
                "Remove this credential from the current vault? Encrypted backups may retain it.")
                != QMessageBox::Yes) return;
            if (!session_) return;
            if (const char *error = solune_purge(session_, id))
                return rejectError(this, "Could not delete credential", error);
            markDirty(true);
            QTimer::singleShot(0, this, [this] { rebuild(); });
        });
    }

    void changeStatus(uint64_t id, uint8_t status) {
        if (!session_) return;
        if (const char *error = solune_status(session_, id, status))
            return rejectError(this, "Could not move credential", error);
        markDirty(true);
        QTimer::singleShot(0, this, [this, id] { rebuild(id); });
    }

    void copyField(int index) {
        SoluneEntry entry{};
        if (!selected(entry) || !entry.fields[index].length) return;
        clipboard_.copy(text(entry.fields[index]), clipboard_seconds_);
        solune_touch(session_, entry.id);
        markDirty(true);
        statusBar()->showMessage("Copied · expires in " +
                                  QString::number(clipboard_seconds_) + " seconds", 4000);
    }

    void copyOtp() {
        SoluneEntry entry{};
        if (!selected(entry)) return;
        unsigned char value[8]{};
        uint8_t digits{};
        uint64_t next{};
        if (const char *error = solune_otp(session_, entry.id, value, &digits, &next))
            return rejectError(this, "Could not generate code", error);
        if (next) {
            if (const char *error = solune_advance_hotp(session_, entry.id, next)) {
                solune_wipe(value, sizeof(value));
                return rejectError(this, "Could not advance counter", error);
            }
            markDirty(true);
            if (!save()) {
                solune_wipe(value, sizeof(value));
                rebuild(entry.id);
                return;
            }
        }
        clipboard_.copy(text({value, digits}), clipboard_seconds_);
        solune_wipe(value, sizeof(value));
        solune_touch(session_, entry.id);
        markDirty(true);
        if (next) rebuild(entry.id);
        statusBar()->showMessage("Authenticator code copied", 4000);
    }

    void hideValue(int index) {
        if (auto value = reveals_.take(index)) value->setText("••••••••••");
        if (auto button = reveal_buttons_.value(index)) button->setText("Reveal");
    }

    void conceal() {
        reveal_timer_.stop();
        const auto keys = reveals_.keys();
        for (const int index : keys) hideValue(index);
    }

    void preferences() {
        QDialog dialog(this);
        dialog.setWindowTitle("Preferences");
        auto *form = new QFormLayout(&dialog);
        auto *theme = new QComboBox;
        theme->addItems({"System", "Light", "Dark"});
        theme->setCurrentIndex(theme_);
        auto *font = new QFontComboBox;
        font->setCurrentFont(this->font());
        auto *motion = new QCheckBox("Animate interface transitions");
        motion->setChecked(animations_enabled_);
        auto spin = [](int value, int max, const QString &suffix) {
            auto *result = new QSpinBox;
            result->setRange(1, max);
            result->setValue(value);
            result->setSuffix(suffix);
            return result;
        };
        auto *clipboard = spin(clipboard_seconds_, 300, " seconds");
        auto *conceal = spin(conceal_seconds_, 300, " seconds");
        auto *lock = spin(lock_minutes_, 120, " minutes");
        form->addRow("Appearance", theme);
        form->addRow("Interface font", font);
        form->addRow({}, motion);
        form->addRow("Clipboard clearing", clipboard);
        form->addRow("Conceal after inactivity", conceal);
        form->addRow("Lock after inactivity", lock);
        form->addRow(label("Apps and clipboard history can retain copied secrets.", "Muted"));
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
        form->addRow(buttons);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        if (dialog.exec() != QDialog::Accepted) return;
        theme_ = theme->currentIndex();
        animations_enabled_ = motion->isChecked();
        if (!animations_enabled_) stopTransition();
        setFont(font->currentFont());
        clipboard_seconds_ = clipboard->value();
        conceal_seconds_ = conceal->value();
        lock_minutes_ = lock->value();
        QSettings settings;
        settings.setValue("theme", theme_);
        settings.setValue("font", this->font().family());
        settings.setValue("animations", animations_enabled_);
        settings.setValue("clipboardSeconds", clipboard_seconds_);
        settings.setValue("concealSeconds", conceal_seconds_);
        settings.setValue("lockMinutes", lock_minutes_);
        clipboard_.clear();
        this->conceal();
        if (session_) idle_timer_.start(lock_minutes_ * 60000);
        style();
    }

    void style() {
        const bool dark = theme_ == 2 || (theme_ == 0 &&
            qApp->palette().color(QPalette::Window).lightness() < 128);
        const QString base = dark ? "#181822" : "#f7f5fb";
        const QString panel = dark ? "#21212e" : "#efedf7";
        const QString card = dark ? "#272736" : "#ffffff";
        const QString line = dark ? "#38384a" : "#dcd8e8";
        const QString ink = dark ? "#eeedf7" : "#242235";
        const QString muted = dark ? "#b1aec5" : "#58546c";
        const QString accent = dark ? "#d9c1ff" : "#6842a8";
        const QString selected = dark ? "#443460" : "#e6daf8";
        setStyleSheet(QString(R"(
            QMainWindow,QDialog,QWidget#InspectorContent,QStackedWidget,QScrollArea,
            QWidget#qt_scrollarea_viewport {background:%1;color:%5;}
            QLabel,QCheckBox {color:%5;}
            QMenuBar,QMenu,QStatusBar,QToolBar {background:%2;color:%5;}
            QMenu::item:selected,QMenuBar::item:selected {background:%8;}
            QToolBar {border:0;border-bottom:1px solid %4;spacing:6px;padding:9px;}
            QStatusBar {border-top:1px solid %4;padding:3px 12px;}
            QTreeWidget#Navigation {background:%2;border:0;padding:10px 7px;}
            QTreeView {background:%3;alternate-background-color:%1;color:%5;
                       border:1px solid %4;border-radius:8px;}
            QTreeView::item {min-height:34px;border-radius:4px;}
            QTreeWidget::item {min-height:29px;}
            QTreeView::item:selected {background:%8;color:%5;}
            QHeaderView::section {background:%2;color:%6;border:0;padding:8px;}
            QLineEdit,QPlainTextEdit,QSpinBox,QDateTimeEdit,QComboBox {
                background:%3;color:%5;border:1px solid %4;border-radius:7px;padding:7px;}
            QLineEdit:focus,QPlainTextEdit:focus,QComboBox:focus {
                border:1px solid %7;}
            QPushButton,QToolButton {background:%3;color:%5;border:1px solid %4;
                border-radius:7px;padding:6px 10px;}
            QPushButton:hover,QToolButton:hover {background:%8;}
            QPushButton:disabled,QToolButton:disabled {color:%6;background:%2;}
            QPushButton#Accent,QToolButton#Accent {
                background:%7;color:%9;border:1px solid %7;font-weight:bold;}
            QPushButton#Accent:disabled,QToolButton#Accent:disabled {
                background:%2;color:%6;border-color:%4;}
            QToolBar QToolButton {background:transparent;border-color:transparent;}
            QToolBar QToolButton:hover {background:%8;}
            QLabel#Brand {font-size:21px;font-weight:700;color:%7;}
            QLabel#Hero {font-size:47px;font-weight:700;color:%5;}
            QLabel#Heading {font-size:26px;font-weight:650;color:%5;}
            QLabel#Muted {color:%6;}
            QWidget#FieldCard {background:%3;border:1px solid %4;border-radius:9px;}
            QLabel#FieldValue {font-weight:500;}
            QSplitter::handle {background:%4;width:1px;}
        )").arg(base, panel, card, line, ink, muted, accent, selected,
                dark ? "#231735" : "#ffffff"));
    }
};

} // namespace

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    app.setOrganizationName("Solune");
    app.setApplicationName("Solune");
    app.setDesktopFileName("org.solune.Solune");
    app.setWindowIcon(QIcon(iconPath()));
    if (const char *error = solune_init()) {
        rejectError(nullptr, "Could not initialize Solune", error);
        return 1;
    }
    auto *window = new Window;
    window->show();
    if (app.arguments().size() == 2) {
        QTimer::singleShot(0, window, [window, &app] { window->openPath(app.arguments()[1]); });
    }
    const int status = app.exec();
    solune_shutdown();
    return status;
}
