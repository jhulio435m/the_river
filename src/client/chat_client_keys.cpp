// Identity key, peer public keys (KEY_GET batching, TOFU pins, /trust, /fingerprint) and sealing.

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
#include "common/device_key.h"
#include "common/e2e_crypto.h"
#include "common/protocol/messages.h"
#include "common/scram.h"
#include "common/security_utils.h"
#include "common/shared_config.h"
#include "common/tor_connection.h"
#include "src/client/chat_client_internal.h"

using namespace river::client_detail;

bool ChatClient::HasIdentity() const {
    std::lock_guard<std::mutex> lock(identityKeyMutex_);
    return river::e2e::IsValidKeyPair(identityKey_);
}

std::string ChatClient::OwnPublicKey() const {
    std::lock_guard<std::mutex> lock(identityKeyMutex_);
    return river::e2e::IsValidKeyPair(identityKey_) ? identityKey_.pub32 : std::string();
}

bool ChatClient::SealWithIdentity(const std::string& context,
                                  const std::string& fromUser,
                                  const std::string& toUser,
                                  const std::string& recipientPub,
                                  const std::string& plaintext,
                                  std::string& envelope) const {
    std::lock_guard<std::mutex> lock(identityKeyMutex_);
    if (!river::e2e::IsValidKeyPair(identityKey_)) return false;
    return river::e2e::Seal(identityKey_, recipientPub, context, fromUser, toUser, plaintext, envelope);
}

bool ChatClient::OpenWithIdentity(const std::string& context,
                                  const std::string& fromUser,
                                  const std::string& toUser,
                                  const std::string& senderPub,
                                  const std::string& envelope,
                                  std::string& plaintext) const {
    std::lock_guard<std::mutex> lock(identityKeyMutex_);
    if (!river::e2e::IsValidKeyPair(identityKey_)) return false;
    return river::e2e::Open(identityKey_, senderPub, context, fromUser, toUser, envelope, plaintext);
}

bool ChatClient::LoadOrCreateIdentity(const std::string& user,
                                      const std::string& pass,
                                      const std::string& oldUser,
                                      const std::string& oldPass) {
    const std::string newPath = river::e2e::IdentityFileName(user);
    if (newPath.empty() || pass.empty()) return false;
    const bool changed = !oldUser.empty() && !oldPass.empty();
    const std::string oldPath = changed ? river::e2e::IdentityFileName(oldUser) : std::string();

    river::e2e::KeyPair keyPair;
    bool loaded = false;
    bool hadFile = false;
    if (changed && !oldPath.empty()) {
        // First-login change: keep the existing key, re-encrypted under the new password.
        hadFile = FileExists(oldPath);
        loaded = hadFile && river::e2e::LoadIdentity(oldPath, oldPass, keyPair);
    }
    if (!loaded) {
        const bool newExists = FileExists(newPath);
        hadFile = hadFile || newExists;
        loaded = newExists && river::e2e::LoadIdentity(newPath, pass, keyPair);
    }
    bool generated = false;
    if (!loaded) {
        if (!river::e2e::GenerateKeyPair(keyPair)) return false;
        generated = true;
    }

    bool saved = true;
    if (generated || changed) saved = river::e2e::SaveIdentity(newPath, keyPair, pass);
    if (saved && changed && !oldPath.empty() && oldPath != newPath) std::remove(oldPath.c_str());

    const std::string fingerprint = river::e2e::Fingerprint(keyPair.pub32);
    {
        std::lock_guard<std::mutex> lock(identityKeyMutex_);
        river::e2e::Clear(identityKey_);
        identityKey_.priv32 = keyPair.priv32;
        identityKey_.pub32 = keyPair.pub32;
    }
    if (generated) {
        state_.AddSystemLog(hadFile
            ? "SYSTEM: No se pudo abrir la clave de identidad local; se genero una nueva (huella " + fingerprint +
                  "). Tus contactos veran un aviso de cambio de clave."
            : "SYSTEM: Clave de identidad generada (huella " + fingerprint + ").");
    }
    if (!saved) state_.AddSystemLog("SYSTEM: No se pudo guardar la clave de identidad en disco; solo vale para esta sesion.");
    return true;
}

void ChatClient::PublishIdentityKey() {
    const std::string pub = OwnPublicKey();
    if (pub.empty()) return;
    if (SendRawLine("[KEY_SET]:" + river::base64::EncodeString(pub) + "\n") < 0) {
        state_.SetLastError(UiText("Could not publish the public key.", "No se pudo publicar la clave publica."));
    }
}

void ChatClient::ClearE2EState(bool notifyPending) {
    {
        std::lock_guard<std::mutex> lock(identityKeyMutex_);
        river::e2e::Clear(identityKey_);
    }
    std::map<std::string, std::vector<PendingOutgoingSealed>> outgoing;
    std::map<std::string, std::vector<PendingOutgoingSealed>> held;
    {
        std::lock_guard<std::mutex> lock(peerMutex_);
        peerKeys_.clear();
        keyRequestsInFlight_.clear();
        keyRequestQueue_.clear();
        batchKeyGetUnsupported_ = false;
        keyRetryPending_ = false;
        outgoing.swap(pendingOutgoing_);
        held.swap(heldOutgoing_);
        pendingIncoming_.clear();
        pendingIncomingTotal_ = 0;
        pendingFingerprint_.clear();
        // Re-detected on the next key fetch: the changed key was never pinned.
        unverifiedPeers_.clear();
        heldUploads_.clear();
    }
    for (auto* source : {&outgoing, &held}) {
        for (auto& entry : *source) {
            bool hadText = false;
            for (auto& item : entry.second) {
                if (!item.control) hadText = true;
                WipeString(item.plaintext);
            }
            if (notifyPending && hadText)
                state_.AddSystemLog("SYSTEM: Mensaje privado a " + entry.first + " no enviado (enlace perdido).");
        }
    }
}

bool ChatClient::CachedPeerKey(const std::string& user, std::string& pub) const {
    std::lock_guard<std::mutex> lock(peerMutex_);
    auto it = peerKeys_.find(user);
    if (it == peerKeys_.end()) return false;
    pub = it->second;
    return true;
}

bool ChatClient::IsPeerUnverified(const std::string& user) const {
    std::lock_guard<std::mutex> lock(peerMutex_);
    return unverifiedPeers_.count(user) > 0;
}

void ChatClient::RequestPeerKey(const std::string& user) {
    bool queued = false;
    {
        std::lock_guard<std::mutex> lock(peerMutex_);
        if (keyRequestsInFlight_.insert(user).second) {
            if (keyRequestQueue_.empty()) keyQueueSince_ = std::chrono::steady_clock::now();
            keyRequestQueue_.push_back(user);
            queued = true;
        }
    }
    // On the receive thread the queue is flushed once the current burst of
    // lines has been processed (ReceiveLoop), so e.g. offline PMs from many
    // senders cost a few batch lines instead of one KEY_GET each.
    if (queued && !tlsOnReceiveThread) FlushKeyRequests();
}

void ChatClient::FlushKeyRequests() {
    std::vector<std::string> names;
    bool singleOnly = false;
    {
        std::lock_guard<std::mutex> lock(peerMutex_);
        names.swap(keyRequestQueue_);
        singleOnly = batchKeyGetUnsupported_;
    }
    if (names.empty()) return;
    const std::size_t perLine = singleOnly ? 1 : kMaxKeyGetNamesPerLine;
    std::vector<std::string> failed;
    for (std::size_t i = 0; i < names.size(); i += perLine) {
        const std::size_t end = std::min(names.size(), i + perLine);
        std::string list;
        for (std::size_t j = i; j < end; ++j) {
            if (j > i) list += ",";
            list += names[j];
        }
        if (SendRawLine("[KEY_GET]:" + list + "\n") < 0) failed.insert(failed.end(), names.begin() + i, names.begin() + end);
    }
    if (!failed.empty()) {
        std::lock_guard<std::mutex> lock(peerMutex_);
        for (const auto& name : failed) keyRequestsInFlight_.erase(name);
    }
}

bool ChatClient::SealAndSendLine(bool control,
                                 const std::string& target,
                                 const std::string& targetPub,
                                 const std::string& plaintext) {
    const std::string me = CurrentUser();
    if (me.empty()) return false;
    // Spec 4.4: a fresh message id and the sender clock go inside the sealed
    // plaintext so the recipient can reject replays and show the real time.
    const std::string msgId = river::scram::RandomNonceHex(16);
    if (!IsLowerHex(msgId, 32)) return false;
    std::string wrapped = rm1::Wrap(msgId, NowUnix(), plaintext);
    std::string envelope;
    const bool sealed = SealWithIdentity("pm", me, target, targetPub, wrapped, envelope);
    WipeString(wrapped);
    if (!sealed) return false;
    return SendRawLine(std::string(control ? "[PMX]:" : "[PM2]:") + target + ":" +
                       river::base64::EncodeString(envelope) + "\n") >= 0;
}

bool ChatClient::SendSealedToUser(const std::string& target, const std::string& plaintext, bool control) {
    if (!HasIdentity() || CurrentUser().empty() || !IsValidUsername(target)) return false;
    std::string pub;
    bool queued = false;
    bool held = false;
    {
        std::lock_guard<std::mutex> lock(peerMutex_);
        auto it = peerKeys_.find(target);
        if (unverifiedPeers_.count(target) > 0) {
            // The peer's key changed and the user has not accepted it yet.
            auto& queue = heldOutgoing_[target];
            if (queue.size() >= kMaxHeldPerPeer) return false;
            queue.push_back({control, plaintext});
            held = true;
        } else if (it != peerKeys_.end()) {
            pub = it->second;
        } else {
            auto& queue = pendingOutgoing_[target];
            if (queue.size() >= kMaxPendingPerPeer) return false;
            queue.push_back({control, plaintext});
            queued = true;
        }
    }
    if (held) {
        state_.AddSystemLog(std::string("SYSTEM: ") + (control ? "Solicitud de adjunto" : "Mensaje privado") + " a " +
                            target + " retenido: su clave cambio. Usa /trust " + target +
                            " para aceptar la nueva clave.");
        return true;
    }
    if (queued) {
        // Sent once the KEY: reply arrives (HandleKeyReply).
        RequestPeerKey(target);
        return true;
    }
    return SealAndSendLine(control, target, pub, plaintext);
}

void ChatClient::LoadKnownKeysLocked() {
    if (pinsLoaded_) return;
    pinsLoaded_ = true;
    std::ifstream input(kKnownKeysFile);
    if (!input.is_open()) return;
    std::string line;
    int lines = 0;
    while (lines++ < kMaxKnownKeyLines && std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::size_t space = line.find(' ');
        if (space == std::string::npos) continue;
        const std::string user = line.substr(0, space);
        const std::string fingerprint = line.substr(space + 1);
        if (!IsValidUsername(user) || fingerprint.empty() || fingerprint.size() > 64) continue;
        knownKeyPins_[user] = fingerprint;
    }
}

bool ChatClient::SaveKnownKeysLocked() const {
    const std::string target = kKnownKeysFile;
    const std::string temp = target + ".tmp";
    {
        std::ofstream out(temp, std::ios::trunc);
        if (!out.is_open()) return false;
        for (const auto& entry : knownKeyPins_) out << entry.first << " " << entry.second << "\n";
        out.flush();
        if (!out.good()) {
            out.close();
            std::remove(temp.c_str());
            return false;
        }
    }
    if (std::rename(temp.c_str(), target.c_str()) != 0) {
        // Windows rename() refuses to overwrite an existing file.
        std::remove(target.c_str());
        if (std::rename(temp.c_str(), target.c_str()) != 0) {
            std::remove(temp.c_str());
            return false;
        }
    }
    return true;
}

ChatClient::PinResult ChatClient::CheckAndPinPeerKey(const std::string& user, const std::string& pub) {
    const std::string fingerprint = river::e2e::Fingerprint(pub);
    std::lock_guard<std::mutex> lock(pinsMutex_);
    LoadKnownKeysLocked();
    auto it = knownKeyPins_.find(user);
    if (it == knownKeyPins_.end()) {
        knownKeyPins_[user] = fingerprint;  // first sight: trust on first use
        SaveKnownKeysLocked();
        return PinResult::FirstSight;
    }
    // A changed key is never re-pinned automatically: /trust does that.
    return it->second == fingerprint ? PinResult::Matches : PinResult::Changed;
}

void ChatClient::HandleKeyReply(const std::string& rest) {
    // KEY:<user>:<pubkeyB64>  or  KEY:<user>:-
    const std::size_t sep = rest.find(':');
    if (sep == std::string::npos) return;
    const std::string user = rest.substr(0, sep);
    const std::string value = rest.substr(sep + 1);

    if (user.find(',') != std::string::npos) {
        // A server without the batch form answered "KEY:<a,b,...>:-" for the
        // whole list: ask again one name per line.
        const std::vector<std::string> names = SplitByDelimiter(user, ',');
        {
            std::lock_guard<std::mutex> lock(peerMutex_);
            batchKeyGetUnsupported_ = true;
            for (const auto& name : names) {
                if (IsValidUsername(name) && keyRequestsInFlight_.count(name) > 0) {
                    if (keyRequestQueue_.empty()) keyQueueSince_ = std::chrono::steady_clock::now();
                    keyRequestQueue_.push_back(name);
                }
            }
        }
        FlushKeyRequests();
        return;
    }
    if (!IsValidUsername(user)) return;

    std::string pub;
    const bool hasKey = value != "-" && river::base64::DecodeToString(value, pub) &&
                        pub.size() == river::e2e::kKeyBytes;
    std::vector<PendingOutgoingSealed> outgoing;
    std::vector<PendingIncomingSealed> incoming;
    std::vector<UploadJob> uploads;
    bool wantedFingerprint = false;
    const PinResult pin = hasKey ? CheckAndPinPeerKey(user, pub) : PinResult::Matches;
    const std::string fingerprint = hasKey ? river::e2e::Fingerprint(pub) : std::string();
    bool warn = false;
    std::size_t newlyHeldText = 0;
    {
        std::lock_guard<std::mutex> lock(peerMutex_);
        keyRequestsInFlight_.erase(user);
        if (hasKey) peerKeys_[user] = pub;
        else peerKeys_.erase(user);
        auto out = pendingOutgoing_.find(user);
        if (out != pendingOutgoing_.end()) {
            outgoing.swap(out->second);
            pendingOutgoing_.erase(out);
        }
        auto in = pendingIncoming_.find(user);
        if (in != pendingIncoming_.end()) {
            incoming.swap(in->second);
            pendingIncomingTotal_ -= std::min(pendingIncomingTotal_, incoming.size());
            pendingIncoming_.erase(in);
        }
        wantedFingerprint = pendingFingerprint_.erase(user) > 0;
        if (hasKey && pin == PinResult::Changed) {
            // Hold everything for this peer until the user runs /trust.
            std::string& shown = unverifiedPeers_[user];
            if (shown != fingerprint) {
                shown = fingerprint;
                warn = true;
            }
            auto& heldQueue = heldOutgoing_[user];
            for (auto& item : outgoing) {
                if (!item.control) ++newlyHeldText;
                if (heldQueue.size() < kMaxHeldPerPeer) heldQueue.push_back(std::move(item));
                else WipeString(item.plaintext);
            }
            outgoing.clear();
        } else if (hasKey) {
            // The key matches the pin again: release what was held for it.
            if (unverifiedPeers_.erase(user) > 0) {
                auto held = heldOutgoing_.find(user);
                if (held != heldOutgoing_.end()) {
                    held->second.insert(held->second.end(), std::make_move_iterator(outgoing.begin()),
                                        std::make_move_iterator(outgoing.end()));
                    outgoing.swap(held->second);
                    heldOutgoing_.erase(held);
                }
                auto heldUp = heldUploads_.find(user);
                if (heldUp != heldUploads_.end()) {
                    uploads.swap(heldUp->second);
                    heldUploads_.erase(heldUp);
                }
            }
        }
    }

    if (!hasKey) {
        const std::string noKey = user + " aun no tiene clave publica.";
        bool reported = false;
        for (auto& item : outgoing) {
            if (item.control && item.plaintext.rfind("@attachreq|", 0) == 0) {
                const std::vector<std::string> parts = SplitByDelimiter(item.plaintext, '|');
                if (parts.size() >= 2) {
                    IncomingAttachmentTransfer dropped;
                    {
                        std::lock_guard<std::mutex> lock(incomingAttachmentMutex_);
                        auto it = incomingAttachments_.find(user + "|" + parts[1]);
                        if (it != incomingAttachments_.end()) {
                            dropped = std::move(it->second);
                            incomingAttachments_.erase(it);
                        }
                    }
                    DiscardIncomingTransfer(dropped);
                    state_.UpdateAttachmentState(user, parts[1], AttachmentTransferState::Failed);
                }
            }
            WipeString(item.plaintext);
            reported = true;
        }
        if (reported || wantedFingerprint) {
            state_.SetLastError(noKey);
            state_.AddSystemLog("SYSTEM: " + noKey);
        }
        for (std::size_t i = 0; i < incoming.size(); ++i) state_.AddSystemLog("[PM ilegible de " + user + "]");
        return;
    }

    if (warn) {
        state_.AddSystemLog("[!] La clave de " + user + " cambio (huella " + fingerprint +
                            "). Verificala por otro canal. Usa /trust " + user + " para aceptar la nueva clave.");
    }
    if (newlyHeldText > 0) {
        state_.AddSystemLog("SYSTEM: Mensaje privado a " + user + " retenido hasta que aceptes su nueva clave (/trust " +
                            user + ").");
    }
    if (wantedFingerprint) {
        state_.AddSystemLog("SYSTEM: Huella de " + user + ": " + fingerprint +
                            (pin == PinResult::Changed ? " (NO verificada: usa /trust " + user + " para aceptarla)" : ""));
    }
    for (auto& item : outgoing) {
        if (!SealAndSendLine(item.control, user, pub, item.plaintext) && !item.control)
            state_.AddSystemLog("SYSTEM: Could not send the private message.");
        WipeString(item.plaintext);
    }
    for (const auto& job : uploads) {
        if (job.requesterPub == pub) StartAttachmentUpload(job);
    }
    for (const auto& item : incoming) DeliverIncomingSealed(user, pub, item);
}

void ChatClient::HandleKeyChanged(const std::string& user) {
    if (!IsValidUsername(user) || user == CurrentUser()) return;
    std::lock_guard<std::mutex> lock(peerMutex_);
    peerKeys_.erase(user);
}

void ChatClient::TrustPeerKey(const std::string& user) {
    if (!IsValidUsername(user) || user == CurrentUser()) {
        state_.AddSystemLog("SYSTEM: Usage: /trust <user>");
        return;
    }
    std::string fingerprint;
    {
        std::lock_guard<std::mutex> lock(peerMutex_);
        auto it = unverifiedPeers_.find(user);
        if (it == unverifiedPeers_.end()) {
            state_.AddSystemLog("SYSTEM: No hay ningun cambio de clave pendiente de aceptar para " + user + ".");
            return;
        }
        fingerprint = it->second;
    }
    {
        // Pin exactly the fingerprint the warning showed.
        std::lock_guard<std::mutex> lock(pinsMutex_);
        LoadKnownKeysLocked();
        knownKeyPins_[user] = fingerprint;
        SaveKnownKeysLocked();
    }
    std::vector<PendingOutgoingSealed> outgoing;
    std::vector<UploadJob> uploads;
    std::string pub;
    bool keyCurrent = false;
    {
        std::lock_guard<std::mutex> lock(peerMutex_);
        auto it = unverifiedPeers_.find(user);
        if (it != unverifiedPeers_.end() && it->second == fingerprint) unverifiedPeers_.erase(it);
        auto held = heldOutgoing_.find(user);
        if (held != heldOutgoing_.end()) {
            outgoing.swap(held->second);
            heldOutgoing_.erase(held);
        }
        auto heldUp = heldUploads_.find(user);
        if (heldUp != heldUploads_.end()) {
            uploads.swap(heldUp->second);
            heldUploads_.erase(heldUp);
        }
        auto key = peerKeys_.find(user);
        keyCurrent = key != peerKeys_.end() && river::e2e::Fingerprint(key->second) == fingerprint;
        if (keyCurrent) {
            pub = key->second;
        } else {
            // Not cached (or changed again): send once the key is fetched and
            // matches the new pin.
            auto& queue = pendingOutgoing_[user];
            for (auto& item : outgoing) queue.push_back(std::move(item));
            outgoing.clear();
        }
    }
    state_.AddSystemLog("SYSTEM: Nueva clave de " + user + " aceptada (huella " + fingerprint + ").");
    if (!keyCurrent) {
        RequestPeerKey(user);
        return;
    }
    for (auto& item : outgoing) {
        if (!SealAndSendLine(item.control, user, pub, item.plaintext) && !item.control)
            state_.AddSystemLog("SYSTEM: Could not send the private message.");
        WipeString(item.plaintext);
    }
    for (const auto& job : uploads) {
        if (job.requesterPub == pub) StartAttachmentUpload(job);
    }
}

void ChatClient::ShowFingerprint(const std::string& user) {
    const std::string me = CurrentUser();
    if (user.empty() || user == me) {
        const std::string pub = OwnPublicKey();
        if (pub.empty()) {
            state_.AddSystemLog("SYSTEM: No hay clave de identidad cargada (inicia sesion).");
        } else {
            state_.AddSystemLog("SYSTEM: Tu huella: " + river::e2e::Fingerprint(pub));
        }
        return;
    }
    if (!IsValidUsername(user)) {
        state_.AddSystemLog("SYSTEM: Invalid target user '" + user + "'.");
        return;
    }
    std::string pub;
    if (CachedPeerKey(user, pub)) {
        state_.AddSystemLog("SYSTEM: Huella de " + user + ": " + river::e2e::Fingerprint(pub) +
                            (IsPeerUnverified(user) ? " (NO verificada: usa /trust " + user + " para aceptarla)" : ""));
        return;
    }
    if (!state_.IsAuthenticated()) {
        state_.AddSystemLog("SYSTEM: Sin sesion activa para consultar claves.");
        return;
    }
    {
        std::lock_guard<std::mutex> lock(peerMutex_);
        pendingFingerprint_.insert(user);
    }
    state_.AddSystemLog("SYSTEM: Solicitando la clave publica de " + user + "...");
    RequestPeerKey(user);
}

void ChatClient::ShowDeviceFingerprint() {
    // Loads (or creates) the key that the next login will sign with.
    if (!EnsureDeviceKey()) {
        state_.AddSystemLog("SYSTEM: El archivo " + river::device::FileName() + " esta danado.");
        return;
    }
    std::string pub;
    {
        std::lock_guard<std::mutex> lock(deviceKeyMutex_);
        pub = deviceKey_.pub32;
    }
    state_.AddSystemLog("SYSTEM: Huella de este equipo: " + river::device::Fingerprint(pub));
}
