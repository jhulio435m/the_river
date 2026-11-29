// End-to-end private messages: sending, PM2/PMX delivery and RM1 replay protection.

#include "client/chat_client.h"

#include <chrono>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "client/attachment_utils.h"
#include "client/platform_runtime.h"
#include "common/base64.h"
#include "common/e2e_crypto.h"
#include "common/protocol/messages.h"
#include "common/scram.h"
#include "common/security_utils.h"
#include "common/shared_config.h"
#include "common/tor_connection.h"
#include "src/client/chat_client_internal.h"

using namespace river::client_detail;

namespace rm1 {

std::string Wrap(const std::string& msgIdHex, long long senderTs, const std::string& payload) {
    return "RM1|" + msgIdHex + "|" + std::to_string(senderTs) + "|" + payload;
}

bool Parse(const std::string& plaintext, std::string& msgIdHex, long long& senderTs, std::string& payload) {
    // "RM1|" + 32 lowercase hex + "|" + decimal ts + "|" + payload (may contain '|').
    if (plaintext.rfind("RM1|", 0) != 0) return false;
    const std::size_t idEnd = plaintext.find('|', 4);
    if (idEnd == std::string::npos) return false;
    const std::string id = plaintext.substr(4, idEnd - 4);
    if (!IsLowerHex(id, 32)) return false;
    const std::size_t tsEnd = plaintext.find('|', idEnd + 1);
    if (tsEnd == std::string::npos) return false;
    long long ts = 0;
    if (!ParseUnixTs(plaintext.substr(idEnd + 1, tsEnd - idEnd - 1), ts) || ts <= 0) return false;
    msgIdHex = id;
    senderTs = ts;
    payload = plaintext.substr(tsEnd + 1);
    return true;
}

}  // namespace rm1

bool ChatClient::SendPrivateMessage(const std::string& /*fromUser*/, const std::string& target, const std::string& message) {
    if (!HasIdentity()) {
        state_.SetLastError(UiText("No identity key loaded: private messages need an active session.",
                                   "No hay clave de identidad cargada: los mensajes privados requieren una sesion activa."));
        return false;
    }
    if (!SendSealedToUser(target, message, false)) {
        state_.SetLastError(UiText("Could not send the private message.", "No se pudo enviar el mensaje privado."));
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Identity keys, key directory, TOFU pins
// ---------------------------------------------------------------------------

void ChatClient::HandleIncomingSealed(const std::string& rest, bool control) {
    std::string from;
    std::string payload;
    long long ts = 0;
    if (!SplitSenderTsPayload(rest, from, ts, payload) || !IsValidUsername(from)) return;

    PendingIncomingSealed item;
    item.control = control;
    item.unixTs = ts;
    if (!river::base64::DecodeToString(payload, item.envelope) || item.envelope.empty()) {
        if (!control) state_.AddSystemLog("[PM ilegible de " + from + "]");
        return;
    }

    std::string pub;
    bool queued = false;
    bool overflow = false;
    {
        std::lock_guard<std::mutex> lock(peerMutex_);
        auto it = peerKeys_.find(from);
        if (it != peerKeys_.end()) {
            pub = it->second;
        } else {
            auto& queue = pendingIncoming_[from];
            if (queue.size() >= kMaxPendingIncomingPerPeer || pendingIncomingTotal_ >= kMaxPendingIncomingTotal) {
                overflow = true;
            } else {
                queue.push_back(std::move(item));
                ++pendingIncomingTotal_;
            }
            queued = true;
        }
    }
    if (overflow) {
        state_.AddSystemLog("[PM ilegible de " + from + "]");
        return;
    }
    if (queued) {
        // Opened once the sender's KEY: reply arrives (e.g. offline PMs right after login).
        RequestPeerKey(from);
        return;
    }
    DeliverIncomingSealed(from, pub, item);
}

void ChatClient::DeliverIncomingSealed(const std::string& from,
                                       const std::string& fromPub,
                                       const PendingIncomingSealed& item) {
    const std::string me = CurrentUser();
    std::string plaintext;
    std::string msgId;
    std::string payload;
    long long senderTs = 0;
    if (me.empty() || !OpenWithIdentity("pm", from, me, fromPub, item.envelope, plaintext) ||
        !rm1::Parse(plaintext, msgId, senderTs, payload)) {
        // Undecryptable, or not in the RM1 format (spec 4.4): rejected.
        WipeString(plaintext);
        state_.AddSystemLog("[PM ilegible de " + from + "]");
        return;
    }
    WipeString(plaintext);
    const SeenResult seen = CheckAndRecordMessageId(me, from, msgId, senderTs);
    if (seen != SeenResult::Accepted) {
        WipeString(payload);
        if (!item.control) {
            state_.AddSystemLog(seen == SeenResult::Duplicate
                                    ? "SYSTEM: [!] Mensaje privado repetido de " + from + " descartado (reenvio)."
                                    : "SYSTEM: [!] Mensaje privado de " + from +
                                          " descartado (marca de tiempo fuera de rango).");
        }
        return;
    }
    const bool unverified = IsPeerUnverified(from);
    if (HandleAttachmentPrivateControl(from, fromPub, payload, unverified)) return;
    if (item.control) return;  // [PMX] only carries attachment control
    // The authenticated sender clock replaces the server timestamp.
    state_.AddIncomingPrivateMessage(from, unverified ? kUnverifiedPrefix + payload : payload, senderTs, me);
    WipeString(payload);
}

// ---------------------------------------------------------------------------
// Replay protection: seen RM1 message ids (spec 4.4)
// ---------------------------------------------------------------------------

bool ChatClient::InsertSeenLocked(SeenPeerIds& peer, const std::string& msgId, long long ts, bool& evicted) {
    if (!peer.ids.emplace(msgId, ts).second) return false;
    peer.byTs.emplace(ts, msgId);
    while (peer.ids.size() > rm1::kMaxIdsPerPeer && !peer.byTs.empty()) {
        // Anything at or before an evicted id's timestamp is rejected from now on,
        // so evicting never reopens a replay window.
        auto oldest = peer.byTs.begin();
        peer.watermark = std::max(peer.watermark, oldest->first);
        peer.ids.erase(oldest->second);
        peer.byTs.erase(oldest);
        evicted = true;
    }
    return true;
}

void ChatClient::LoadSeenIdsLocked() {
    if (seenLoaded_) return;
    seenLoaded_ = true;
    std::ifstream input(rm1::kSeenIdsFile);
    if (!input.is_open()) return;
    const long long minTs = NowUnix() - rm1::kMaxAgeSeconds;
    std::string line;
    std::size_t lines = 0;
    bool pruned = false;
    while (lines < kMaxSeenFileLines && std::getline(input, line)) {
        ++lines;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::istringstream in(line);
        std::string tag;
        std::string me;
        std::string peer;
        in >> tag >> me >> peer;
        if (!IsValidUsername(me) || !IsValidUsername(peer)) continue;
        SeenPeerIds& entry = seenIds_[me + " " + peer];
        if (tag == "S") {
            std::string id;
            std::string tsText;
            long long ts = 0;
            in >> id >> tsText;
            if (!IsLowerHex(id, 32) || !ParseUnixTs(tsText, ts)) continue;
            if (ts < minTs) {
                pruned = true;  // rejected by age anyway
                continue;
            }
            bool evicted = false;
            InsertSeenLocked(entry, id, ts, evicted);
        } else if (tag == "W") {
            std::string tsText;
            long long ts = 0;
            in >> tsText;
            if (ParseUnixTs(tsText, ts)) entry.watermark = std::max(entry.watermark, ts);
        }
    }
    seenFileLines_ = lines;
    std::size_t live = 0;
    for (const auto& entry : seenIds_) live += entry.second.ids.size() + 1;
    if (pruned || seenFileLines_ > live * 2 + 1000) CompactSeenIdsLocked();
}

void ChatClient::CompactSeenIdsLocked() {
    const std::string target = rm1::kSeenIdsFile;
    const std::string temp = target + ".tmp";
    const long long minTs = NowUnix() - rm1::kMaxAgeSeconds;
    std::size_t lines = 0;
    {
        std::ofstream out(temp, std::ios::trunc);
        if (!out.is_open()) return;
        for (const auto& entry : seenIds_) {
            // A watermark older than the age limit adds nothing.
            if (entry.second.watermark >= minTs) {
                out << "W " << entry.first << " " << entry.second.watermark << "\n";
                ++lines;
            }
            for (const auto& id : entry.second.ids) {
                out << "S " << entry.first << " " << id.first << " " << id.second << "\n";
                ++lines;
            }
        }
        out.flush();
        if (!out.good()) {
            out.close();
            std::remove(temp.c_str());
            return;
        }
    }
    if (std::rename(temp.c_str(), target.c_str()) != 0) {
        std::remove(target.c_str());
        if (std::rename(temp.c_str(), target.c_str()) != 0) {
            std::remove(temp.c_str());
            return;
        }
    }
    seenFileLines_ = lines;
}

ChatClient::SeenResult ChatClient::CheckAndRecordMessageId(const std::string& me,
                                                           const std::string& peer,
                                                           const std::string& msgId,
                                                           long long senderTs) {
    const long long now = NowUnix();
    if (senderTs > now + rm1::kMaxFutureSeconds) return SeenResult::BadTimestamp;
    if (senderTs < now - rm1::kMaxAgeSeconds) return SeenResult::TooOld;
    std::lock_guard<std::mutex> lock(seenMutex_);
    LoadSeenIdsLocked();
    const std::string key = me + " " + peer;
    SeenPeerIds& entry = seenIds_[key];
    if (senderTs <= entry.watermark) return SeenResult::TooOld;
    if (entry.ids.count(msgId) > 0) return SeenResult::Duplicate;
    bool evicted = false;
    InsertSeenLocked(entry, msgId, senderTs, evicted);
    {
        // Append-only between compactions; flushed before the message is shown.
        std::ofstream out(rm1::kSeenIdsFile, std::ios::app);
        if (out.is_open()) {
            out << "S " << key << " " << msgId << " " << senderTs << "\n";
            if (evicted) out << "W " << key << " " << entry.watermark << "\n";
            out.flush();
        }
    }
    seenFileLines_ += evicted ? 2 : 1;
    std::size_t live = 0;
    for (const auto& peerEntry : seenIds_) live += peerEntry.second.ids.size() + 1;
    if (seenFileLines_ > live * 2 + 1000) CompactSeenIdsLocked();
    return SeenResult::Accepted;
}
