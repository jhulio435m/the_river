#include "common/protocol/messages.h"

#include "common/protocol/wire.h"

namespace river::protocol {

bool ParseAuthStart(const std::string& args, AuthStart& out) {
    const std::vector<std::string> f = SplitFields(args);
    if (f.size() != 4) return false;
    out = AuthStart{f[0], f[1], f[2], f[3]};
    return true;
}

bool ParseAuthProof(const std::string& args, AuthProof& out) {
    const std::vector<std::string> f = SplitFields(args);
    if (f.size() != 4 && f.size() != 6 && f.size() != 7) return false;
    out = AuthProof{f[0], f[1], f[2], f[3], "", "", ""};
    if (f.size() >= 6) {
        out.devicePubB64 = f[4];
        out.deviceSigB64 = f[5];
    }
    if (f.size() == 7) out.enrollCode = f[6];
    return true;
}

bool ParseChange2(const std::string& args, Change2& out) {
    const std::vector<std::string> f = SplitFields(args);
    if (f.size() != 5) return false;
    out = Change2{f[0], f[1], f[2], f[3], f[4]};
    return true;
}

bool ParsePrivateEnvelope(const std::string& args, PrivateEnvelope& out) {
    const std::size_t sep = args.find(':');
    if (sep == std::string::npos) return false;
    out.target = args.substr(0, sep);
    out.envelopeB64 = args.substr(sep + 1);
    return true;
}

bool ParseAttachOffer(const std::string& args, AttachOffer& out) {
    const std::vector<std::string> f = SplitFields(args);
    if (f.size() != 5) return false;
    out = AttachOffer{f[0], f[1], f[2], f[3], f[4]};
    return true;
}

bool ParseAuthTotp(const std::string& args, AuthTotp& out) {
    if (StartsWith(args, "backup:")) {
        out = AuthTotp{AuthTotp::Kind::Backup, args.substr(7)};
    } else if (StartsWith(args, "resume:")) {
        out = AuthTotp{AuthTotp::Kind::Resume, args.substr(7)};
    } else {
        out = AuthTotp{AuthTotp::Kind::Code, args};
    }
    return !out.value.empty() && out.value.size() <= 128;
}

std::vector<std::string> ParseKeyGetNames(const std::string& args, std::size_t maxNames) {
    std::vector<std::string> names;
    std::size_t start = 0;
    while (start <= args.size() && names.size() < maxNames) {
        std::size_t comma = args.find(',', start);
        if (comma == std::string::npos) comma = args.size();
        names.push_back(args.substr(start, comma - start));
        start = comma + 1;
    }
    return names;
}

std::string BuildChunkFrame(const ChunkFrame& frame) {
    std::string out;
    out.reserve(frame.peer.size() + frame.attachmentId.size() + 12 + frame.envelope.size());
    AppendSizedString(out, frame.peer);
    AppendSizedString(out, frame.attachmentId);
    AppendU32(out, frame.index);
    AppendU32(out, frame.total);
    out.append(frame.envelope);
    return out;
}

bool ParseChunkFrame(const std::string& payload, ChunkFrame& out) {
    std::size_t offset = 0;
    if (!ReadSizedString(payload, offset, out.peer) || !ReadSizedString(payload, offset, out.attachmentId) ||
        !ReadU32(payload, offset, out.index) || !ReadU32(payload, offset, out.total) ||
        offset >= payload.size()) {
        return false;
    }
    out.envelope = payload.substr(offset);
    return true;
}

}  // namespace river::protocol
