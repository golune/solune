#pragma once

namespace exchange {

constexpr qsizetype maxBytes = 32 * 1024 * 1024;
constexpr size_t maxRows = 100000;
constexpr std::array<const char *, 16> columns{
    "title", "account", "target", "public_data", "folder", "tags", "secret", "auxiliary",
    "notes", "kind", "status", "favorite", "created", "modified", "accessed", "expiration"
};

struct Draft {
    struct Resource {
        QByteArray name, data;
        uint8_t kind = 0;
        Resource(QByteArray title, QByteArray value, uint8_t type = 0)
            : name(std::move(title)), data(std::move(value)), kind(type) {}
        Resource(const Resource &) = delete;
        Resource(Resource &&) = default;
        ~Resource() { wipe(data); }
    };

    SoluneEntry entry{};
    std::array<QByteArray, SoluneFieldCount> fields{};
    std::vector<Resource> resources;
    std::vector<Draft> revisions;
    QString source_path, custom_icon;
    QList<QPair<QString, QString>> references;
    ~Draft() { for (auto &value : fields) wipe(value); }
    Draft() = default;
    Draft(const Draft &) = delete;
    Draft(Draft &&) = default;
    Draft &operator=(Draft &&source) noexcept {
        if (this == &source) return *this;
        for (auto &value : fields) wipe(value);
        entry = source.entry;
        fields = std::move(source.fields);
        resources = std::move(source.resources);
        revisions = std::move(source.revisions);
        source_path = std::move(source.source_path);
        custom_icon = std::move(source.custom_icon);
        references = std::move(source.references);
        return *this;
    }

    SoluneEntry view() const {
        SoluneEntry result = entry;
        for (int index = Title; index < SoluneFieldCount; ++index)
            result.fields[index] = span(fields[index]);
        return result;
    }
};

using Drafts = std::vector<Draft>;

inline QByteArray cell(const SoluneEntry &entry, size_t column) {
    if (column < SoluneFieldCount) {
        const auto item = entry.fields[column];
        if (!item.length) return {};
        return QByteArray(reinterpret_cast<const char *>(item.pointer), qsizetype(item.length));
    }
    switch (column) {
    case 9: return QByteArray::number(entry.kind);
    case 10: return QByteArray::number(entry.status);
    case 11: return QByteArray::number(entry.favorite);
    case 12: return QByteArray::number(qlonglong(entry.created));
    case 13: return QByteArray::number(qlonglong(entry.modified));
    case 14: return QByteArray::number(qlonglong(entry.accessed));
    case 15: return QByteArray::number(qlonglong(entry.expiration));
    default: return {};
    }
}

inline bool assign(Draft &draft, int column, QByteArray value) {
    if (column < SoluneFieldCount) {
        draft.fields[size_t(column)] = std::move(value);
        return true;
    }
    bool valid = false;
    const auto number = value.toLongLong(&valid);
    if (!valid) return false;
    switch (column) {
    case 9:
        if (number < 0 || number >= qlonglong(types.size())) return false;
        draft.entry.kind = uint8_t(number);
        break;
    case 10:
        if (number < 0 || number > 2) return false;
        draft.entry.status = uint8_t(number);
        break;
    case 11:
        if (number < 0 || number > 1) return false;
        draft.entry.favorite = uint8_t(number);
        break;
    case 12: draft.entry.created = number; break;
    case 13: draft.entry.modified = number; break;
    case 14: draft.entry.accessed = number; break;
    case 15: draft.entry.expiration = number; break;
    default: return false;
    }
    return true;
}

inline void appendCsv(QByteArray &output, const QByteArray &value) {
    output += char(34);
    for (const char c : value) {
        if (c == 34) output += char(34);
        output += c;
    }
    output += char(34);
}

inline bool encode(SoluneSession *session, bool json, QByteArray &output) {
    if (json) {
        output = "{\"format\":\"solune-credentials-v1\",\"entries\":[";
    } else {
        for (size_t column = 0; column < columns.size(); ++column) {
            if (column) output += char(44);
            appendCsv(output, columns[column]);
        }
        output += "\r\n";
    }
    const size_t count = solune_count(session);
    for (size_t index = 0; index < count; ++index) {
        SoluneEntry entry{};
        if (!solune_at(session, index, &entry) || !solune_get(session, entry.id, &entry))
            return false;
        if (json && index) output += char(44);
        QJsonObject item;
        for (size_t column = 0; column < columns.size(); ++column) {
            QByteArray value = cell(entry, column);
            if (json) item.insert(columns[column], QString::fromUtf8(value));
            else {
                if (column) output += char(44);
                appendCsv(output, value);
            }
            wipe(value);
        }
        if (json) {
            QByteArray encoded = QJsonDocument(item).toJson(QJsonDocument::Compact);
            output += encoded;
            wipe(encoded);
        } else output += "\r\n";
        if (output.size() > maxBytes - 2) return false;
    }
    if (json) output += "]}";
    return true;
}

inline QString decodeJson(QByteArrayView bytes, Drafts &drafts) {
    QJsonParseError error;
    auto raw = bytes.toByteArray();
    const auto data = QJsonDocument::fromJson(raw, &error);
    wipe(raw);
    if (error.error != QJsonParseError::NoError || !data.isObject())
        return "The import is not a valid Solune JSON document.";
    const auto root = data.object();
    if (root.size() != 2 || root.value("format") != QJsonValue("solune-credentials-v1") ||
        !root.value("entries").isArray()) return "Unsupported JSON schema.";
    const auto entries = root.value("entries").toArray();
    if (entries.size() > qsizetype(maxRows)) return "Too many entries.";
    drafts.reserve(size_t(entries.size()));
    for (const auto &value : entries) {
        if (!value.isObject()) return "Every entry must be an object.";
        const auto item = value.toObject();
        if (item.size() != qsizetype(columns.size()))
            return "Missing or unsupported JSON entry properties.";
        auto &draft = drafts.emplace_back();
        for (size_t column = 0; column < columns.size(); ++column) {
            const auto field = item.value(columns[column]);
            if (!field.isString() || !assign(draft, int(column), field.toString().toUtf8()))
                return "An entry contains an invalid or missing property.";
        }
    }
    return {};
}

inline int csvColumn(QByteArray value) {
    value = value.trimmed().toLower();
    for (size_t index = 0; index < columns.size(); ++index) {
        if (value == columns[index]) return int(index);
    }
    if (value == "group") return Folder;
    if (value == "username" || value == "login") return Account;
    if (value == "password") return Secret;
    if (value == "url" || value == "website") return Target;
    if (value == "name") return Title;
    return -1;
}

inline QString decodeCsv(QByteArrayView bytes, Drafts &drafts) {
    if (bytes.startsWith(QByteArrayView("\xef\xbb\xbf"))) bytes = bytes.sliced(3);
    struct Row {
        std::vector<QByteArray> cells;
        QByteArray field;
        ~Row() { wipe(field); for (auto &cell : cells) wipe(cell); }
    } row;
    std::vector<int> order;
    auto record = [&]() -> QString {
        if (order.empty()) {
            QSet<int> seen;
            for (const auto &value : row.cells) {
                const int mapped = csvColumn(value);
                if (mapped < 0 || seen.contains(mapped))
                    return "The CSV has an unsupported or repeated column. No entries were imported.";
                order.push_back(mapped);
                seen.insert(mapped);
            }
            if (!seen.contains(Title)) return "The CSV must include a title or name column.";
        } else {
            if (drafts.size() == maxRows) return "Too many entries.";
            if (order.size() != row.cells.size()) return "Inconsistent CSV row width.";
            auto &draft = drafts.emplace_back();
            for (size_t index = 0; index < order.size(); ++index) {
                if (!assign(draft, order[index], std::move(row.cells[index])))
                    return "A CSV row contains an invalid value.";
            }
        }
        for (auto &value : row.cells) wipe(value);
        row.cells.clear();
        return {};
    };
    bool quoted = false, afterQuote = false;
    for (qsizetype index = 0; index <= bytes.size(); ++index) {
        const bool end = index == bytes.size();
        const char c = end ? char(10) : bytes[index];
        if (end && quoted) return "An unterminated CSV quote was found.";
        if (quoted) {
            if (c != 34) row.field += c;
            else if (index + 1 < bytes.size() && bytes[index + 1] == 34) {
                row.field += char(34);
                ++index;
            } else {
                quoted = false;
                afterQuote = true;
            }
        } else if (c == 44 || c == 10 || c == 13) {
            if (end && !afterQuote && row.cells.empty() && row.field.isEmpty()) break;
            if (row.cells.size() == columns.size()) return "Too many CSV columns.";
            row.cells.push_back(std::exchange(row.field, {}));
            if (c != 44) {
                if (c == 13 && index + 1 < bytes.size() && bytes[index + 1] == 10) ++index;
                const auto error = record();
                if (!error.isEmpty()) return error;
            }
            afterQuote = false;
        } else if (c == 34 && row.field.isEmpty() && !afterQuote) {
            quoted = true;
        } else {
            if (afterQuote || c == 34) return "An invalid CSV quotation was found.";
            row.field += c;
        }
        if (row.field.size() > 256 * 1024) return "A CSV field is too large.";
    }
    if (order.empty()) return "The CSV has no header.";
    return {};
}

} // namespace exchange
