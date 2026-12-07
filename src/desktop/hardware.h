#pragma once

namespace hardware {

inline QString response(SoluneHardwareKey &key, const QString &tool = {}) {
    const auto program = tool.isEmpty() ? QStandardPaths::findExecutable("ykchalresp") : tool;
    if (program.isEmpty()) return "Install Yubico ykchalresp to unlock with a YubiKey.";
    QProcess process;
    QProcess::UnixProcessParameters limits;
    limits.flags = QProcess::UnixProcessFlag::CloseFileDescriptors;
    limits.lowestFileDescriptorToClose = 3;
    process.setUnixProcessParameters(limits);
    process.setStandardErrorFile(QProcess::nullDevice());
    const QByteArray raw(reinterpret_cast<const char *>(key.spec.challenge),
                         qsizetype(sizeof(key.spec.challenge)));
    process.start(program, {key.spec.slot == 1 ? "-1" : "-2", "-H", "-x",
                            QString::fromLatin1(raw.toHex())});
    if (!process.waitForStarted(3000)) return "Could not start ykchalresp.";
    process.closeWriteChannel();
    if (!process.waitForFinished(45000)) {
        process.kill();
        process.waitForFinished(3000);
        auto abandoned = process.readAllStandardOutput();
        wipe(abandoned);
        return "The YubiKey did not respond in time.";
    }
    auto output = process.readAllStandardOutput();
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
        wipe(output);
        return "No usable YubiKey response. Check the device, configured slot and touch policy.";
    }
    qsizetype length = output.size();
    while (length > 0 && (output[length - 1] == char(10) || output[length - 1] == char(13))) --length;
    const auto nibble = [](unsigned char byte) -> int {
        if (byte >= 48 && byte <= 57) return byte - 48;
        if (byte >= 65 && byte <= 70) return byte - 65 + 10;
        if (byte >= 97 && byte <= 102) return byte - 97 + 10;
        return -1;
    };
    bool valid = length == 40;
    if (valid) {
        for (size_t index = 0; index < sizeof(key.response); ++index) {
            const int upper = nibble(output.at(qsizetype(index * 2)));
            const int lower = nibble(output.at(qsizetype(index * 2 + 1)));
            if (upper < 0 || lower < 0) { valid = false; break; }
            key.response[index] = static_cast<unsigned char>((upper << 4) | lower);
        }
    }
    wipe(output);
    if (valid) return {};
    solune_wipe(key.response, sizeof(key.response));
    return "ykchalresp returned an invalid challenge response.";
}

} // namespace hardware
