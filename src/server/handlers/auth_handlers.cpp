// Login: SCRAM challenge/proof, first-login credential change, the failure
// throttle and session registration.

#include <algorithm>
#include <chrono>
#include <ctime>
#include <thread>

#include "common/base64.h"
#include "common/protocol/messages.h"
#include "common/protocol/wire.h"
#include "common/scram.h"
#include "common/security_utils.h"
#include "server/chat_server.h"
#include "src/server/server_internal.h"

using namespace river::protocol;
using namespace river::server_detail;

ChatServer::Flow ChatServer::OnLegacyLogin(Connection& conn, const std::string&) {
    // v1 handshake (pass-the-hash): no compatibility mode.
    SendLineThenClose(conn.socket, kObsoleteClientNotice);
    return Flow::Continue;
}

ChatServer::Flow ChatServer::OnAuthStart(Connection& conn, const std::string& args) {
    AuthStart msg;
    conn.pendingCombinedNonce.clear();
    if (!ParseAuthStart(args, msg) || msg.version != "2") {
        SendLineThenClose(conn.socket, kObsoleteClientNotice);
        return Flow::Continue;
    }
    if (!IsValidUsername(msg.user) || msg.hwid.empty() || msg.hwid.size() > kMaxHwidChars ||
        HasControlOrSeparator(msg.hwid) || !river::scram::IsHexString(msg.clientNonce, kClientNonceHexChars)) {
        SendLine(conn.socket, "SYSTEM: CREDENCIALES INCORRECTAS.");
        return Flow::Continue;
    }
    river::scram::Credential credential;
    if (repo_.GetCredential(msg.user, credential)) {
        conn.pendingSaltHex = credential.saltHex;
        conn.pendingIterations = credential.iterations;
    } else {
        // Unknown user: deterministic fake salt, fixed iterations.
        conn.pendingSaltHex = FakeSaltHex(msg.user);
        conn.pendingIterations = river::scram::kDefaultIterations;
    }
    const std::string serverNonce = river::scram::RandomNonceHex(kServerNonceBytes);
    if (serverNonce.empty()) {
        SendLine(conn.socket, "SYSTEM: CREDENCIALES INCORRECTAS.");
        return Flow::Continue;
    }
    conn.pendingUser = msg.user;
    conn.pendingHwid = msg.hwid;
    conn.pendingClientNonce = msg.clientNonce;
    conn.pendingCombinedNonce = msg.clientNonce + serverNonce;
    conn.pendingIssuedAt = time(nullptr);
    SendLine(conn.socket, "AUTH_CHALLENGE2:" + conn.pendingCombinedNonce + ":" + conn.pendingSaltHex + ":" +
                              std::to_string(conn.pendingIterations));
    return Flow::Continue;
}

ChatServer::Flow ChatServer::OnAuthProof(Connection& conn, const std::string& args) {
    AuthProof msg;
    std::string proofRaw;
    const bool shapeOk = ParseAuthProof(args, msg) && !conn.pendingCombinedNonce.empty() &&
                         msg.user == conn.pendingUser && msg.hwid == conn.pendingHwid &&
                         msg.combinedNonce == conn.pendingCombinedNonce &&
                         time(nullptr) - conn.pendingIssuedAt <= kLoginChallengeTtlSeconds &&
                         river::base64::DecodeToString(msg.proofB64, proofRaw) &&
                         proofRaw.size() == river::scram::kKeyBytes;
    const std::string user = conn.pendingUser;
    const std::string hwid = conn.pendingHwid;
    const std::string authMessage =
        shapeOk ? river::scram::BuildAuthMessage(user, hwid, conn.pendingClientNonce, conn.pendingCombinedNonce,
                                                 conn.pendingSaltHex, conn.pendingIterations)
                : std::string();
    conn.pendingCombinedNonce.clear();  // single use
    std::string serverSignature;
    LoginResult login;
    if (shapeOk && !authMessage.empty())
        login = AuthorizeLoginProof(user, hwid, authMessage, proofRaw, serverSignature);
    if (login.code != LoginCode::Ok && login.code != LoginCode::FirstLogin) {
        // Throttle: delay failed answers for a username (or the whole server)
        // under attack; never delay a valid proof.
        const int delay = FailureDelayMillis(ToLowerAscii(user));
        if (delay > 0) ThrottleSleep(delay);
        const char* notice = login.code == LoginCode::Blocked        ? "SYSTEM: ACCESO BLOQUEADO."
                             : login.code == LoginCode::HwidMismatch ? "SYSTEM: HWID NO RECONOCIDO."
                                                                     : "SYSTEM: CREDENCIALES INCORRECTAS.";
        if (++conn.failedProofs >= kMaxFailedProofsPerConnection) return CloseWith(conn, notice);
        SendLine(conn.socket, notice);
        return Flow::Continue;
    }

    SendLine(conn.socket, "AUTH_OK:" + river::base64::EncodeString(serverSignature));
    conn.hwid = hwid;
    conn.nick = user;
    conn.isAdmin = login.isAdmin;
    conn.sessionId = RandomHex(16);
    if (repo_.HasTotp(user)) {
        // Second factor: the session starts only after a valid [AUTH_TOTP].
        // AUTH_OK went first, so the client already verified the server.
        conn.twoFactorPending = true;
        conn.firstLoginAfterTwoFactor = login.code == LoginCode::FirstLogin;
        SetPhase(conn.self, kPhaseTwoFactor);
        SendLine(conn.socket, "SYSTEM: 2FA REQUIRED.");
        return Flow::Continue;
    }
    if (login.code == LoginCode::FirstLogin) {
        SendLine(conn.socket, "SYSTEM: FIRST LOGIN. CHANGE REQUIRED.");
        conn.firstLoginPending = true;
        SetPhase(conn.self, kPhaseFirstLogin);
    } else {
        StartAuthenticatedSession(conn, false);
    }
    return Flow::Continue;
}

ChatServer::Flow ChatServer::OnChange2(Connection& conn, const std::string& args) {
    Change2 msg;
    unsigned long long iterations = 0;
    // iter must be exactly kDefaultIterations: a client-chosen count would make
    // that account's challenge distinguishable from the fake one sent for
    // unknown users.
    const bool valid =
        ParseChange2(args, msg) && IsValidUsername(msg.newUser) && !UserRepository::IsReservedUsername(msg.newUser) &&
        ParseStrictUnsigned(msg.iterations, static_cast<unsigned long long>(river::scram::kMaxIterations), iterations) &&
        iterations == static_cast<unsigned long long>(river::scram::kDefaultIterations) &&
        river::scram::IsValidSaltHex(msg.saltHex) &&
        river::scram::IsHexString(msg.storedKeyHex, 2 * river::scram::kKeyBytes) &&
        river::scram::IsHexString(msg.serverKeyHex, 2 * river::scram::kKeyBytes);
    if (!valid || !repo_.CompleteFirstLoginWithCredential(conn.nick, msg.newUser, static_cast<int>(iterations),
                                                          msg.saltHex, msg.storedKeyHex, msg.serverKeyHex)) {
        SendLine(conn.socket, "SYSTEM: ERROR ACTUALIZANDO USUARIO.");
        return Flow::Continue;
    }
    LogRuntime("SEC", "Primer acceso completado: '" + conn.nick + "' -> '" + msg.newUser + "'.");
    conn.nick = msg.newUser;
    conn.sessionId = RandomHex(16);
    conn.isAdmin = false;
    StartAuthenticatedSession(conn, true);
    return Flow::Continue;
}

void ChatServer::StartAuthenticatedSession(Connection& conn, bool afterChange) {
    conn.authed = true;
    conn.firstLoginPending = false;
    SetPhase(conn.self, kPhaseAuthenticated);
    const time_t now = time(nullptr);
    ClientSession session;
    session.socket = conn.socket;
    session.nick = conn.nick;
    session.hwid = conn.hwid;
    session.sessionId = conn.sessionId;
    session.auth = true;
    session.isAdmin = conn.isAdmin;
    session.lastSeen = now;
    session.connectedAt = now;
    CompleteLogin(conn.socket, session, afterChange);
}

void ChatServer::RecordLoginFailure(const std::string& userKey) {
    std::lock_guard<std::mutex> lk(attemptsMutex_);
    const time_t now = time(nullptr);
    if (now - globalFailureWindowStart_ >= 60) {
        globalFailureWindowStart_ = now;
        globalFailures_ = 0;
    }
    ++globalFailures_;
    auto it = loginFailures_.find(userKey);
    if (it == loginFailures_.end()) {
        if (loginFailures_.size() >= kMaxFailureEntries) {
            // Bounded: drop expired entries, else the least recently failed one.
            auto oldest = loginFailures_.end();
            for (auto e = loginFailures_.begin(); e != loginFailures_.end();) {
                if (now - e->second.lastFailure > kUserFailureWindowSeconds) {
                    e = loginFailures_.erase(e);
                    continue;
                }
                if (oldest == loginFailures_.end() || e->second.lastFailure < oldest->second.lastFailure) oldest = e;
                ++e;
            }
            if (loginFailures_.size() >= kMaxFailureEntries && oldest != loginFailures_.end())
                loginFailures_.erase(oldest);
        }
        it = loginFailures_.emplace(userKey, FailureEntry{}).first;
    }
    FailureEntry& entry = it->second;
    if (now - entry.windowStart > kUserFailureWindowSeconds) {
        entry.windowStart = now;
        entry.count = 0;
    }
    ++entry.count;
    entry.lastFailure = now;
    if (entry.count == kUserFailuresBeforeDelay)
        LogRuntime("SEC", "Usuario '" + userKey + "': " + std::to_string(entry.count) +
                              " fallos de autenticacion; se ralentizan las respuestas fallidas.");
}

void ChatServer::ClearLoginFailures(const std::string& userKey) {
    std::lock_guard<std::mutex> lk(attemptsMutex_);
    loginFailures_.erase(userKey);
}

int ChatServer::FailureDelayMillis(const std::string& userKey) {
    std::lock_guard<std::mutex> lk(attemptsMutex_);
    const time_t now = time(nullptr);
    int delay = 0;
    auto it = loginFailures_.find(userKey);
    if (it != loginFailures_.end() && now - it->second.windowStart <= kUserFailureWindowSeconds &&
        it->second.count > kUserFailuresBeforeDelay) {
        delay = (it->second.count - kUserFailuresBeforeDelay) * kFailureDelayStepMillis;
    }
    if (now - globalFailureWindowStart_ < 60 && globalFailures_ > kGlobalFailuresBeforeDelay)
        delay = std::max(delay, 2 * kFailureDelayStepMillis);
    return std::min(delay, kFailureDelayMaxMillis);
}

void ChatServer::PruneLoginFailures() {
    std::lock_guard<std::mutex> lk(attemptsMutex_);
    const time_t now = time(nullptr);
    for (auto it = loginFailures_.begin(); it != loginFailures_.end();) {
        if (now - it->second.lastFailure > kUserFailureWindowSeconds) it = loginFailures_.erase(it);
        else ++it;
    }
}

void ChatServer::ThrottleSleep(int millis) {
    for (int waited = 0; waited < millis && !stopping_.load(); waited += 50)
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
}

ChatServer::LoginResult ChatServer::AuthorizeLoginProof(const std::string& username,
                                                        const std::string& hwid,
                                                        const std::string& authMessage,
                                                        const std::string& clientProofRaw,
                                                        std::string& serverSignatureRaw) {
    serverSignatureRaw.clear();
    // No lockout: a valid proof is always evaluated (and admitted by the
    // account policy below). Failures are throttled by the caller instead,
    // so nobody can lock another user (or the admin) out by guessing.
    const std::string userKey = ToLowerAscii(username);

    LoginResult result;
    river::scram::Credential credential;
    bool proofOk = false;
    if (repo_.GetCredential(username, credential)) {
        proofOk = !authMessage.empty() &&
                  river::scram::VerifyClientProof(credential, authMessage, clientProofRaw);
    } else {
        // Unknown user (or unusable stored value): do the same verification
        // work against a credential nobody can satisfy, then fail.
        river::scram::Credential dummy;
        if (river::scram::CredentialFromParts(river::scram::kDefaultIterations, FakeSaltHex(username),
                                              std::string(64, '0'), std::string(64, '0'), dummy)) {
            river::scram::VerifyClientProof(dummy, authMessage, clientProofRaw);
        }
    }
    if (proofOk) serverSignatureRaw = river::scram::ServerSignature(credential, authMessage);

    if (!proofOk || serverSignatureRaw.size() != river::scram::kKeyBytes) {
        serverSignatureRaw.clear();
        result.code = LoginCode::InvalidCredentials;
    } else {
        UserRecord record = repo_.FindUserByUsername(username);
        result.isAdmin = record.isAdmin;
        if (!record.found) {
            result.code = LoginCode::InvalidCredentials;
        } else if (!record.isAdmin && repo_.IsHwidBanned(hwid)) {
            result.code = LoginCode::Blocked;
        } else if (!record.isAdmin && !record.hwid.empty() && record.hwid != hwid) {
            result.code = LoginCode::HwidMismatch;
        } else {
            if (!record.isAdmin && record.hwid.empty()) repo_.UpdateUserHwid(username, hwid);
            result.code = record.firstLogin ? LoginCode::FirstLogin : LoginCode::Ok;
        }
        if (result.code != LoginCode::Ok && result.code != LoginCode::FirstLogin) serverSignatureRaw.clear();
    }

    if (result.code == LoginCode::Ok || result.code == LoginCode::FirstLogin) {
        ClearLoginFailures(userKey);
    } else if (result.code == LoginCode::InvalidCredentials) {
        RecordLoginFailure(userKey);
    }
    return result;
}

void ChatServer::CompleteLogin(SocketHandle clientSocket, const ClientSession& session, bool afterChange) {
    {
        // Held across registration, history replay and the offline drain so
        // no MSG/PM2 is missed or delivered twice (see chat_server.h).
        std::lock_guard<std::mutex> delivery(deliveryMutex_);
        if (afterChange) SendLine(clientSocket, "SYSTEM: ACTUALIZADO.");
        SendLine(clientSocket, "SYSTEM: ACCESO CONCEDIDO.");
        SendLine(clientSocket, "SESSION:" + session.sessionId);
        RegisterAuthenticatedSession(session);

        const std::vector<RoomMessage> history = repo_.RecentRoomMessages(UserRepository::kRoomHistoryReplay);
        SendLine(clientSocket, "HISTORY_BEGIN:" + std::to_string(history.size()));
        for (const auto& msg : history) {
            SendLine(clientSocket, "HIST:" + msg.fromUser + ":" + std::to_string(msg.ts) + ":" + msg.textB64);
        }
        SendLine(clientSocket, "HISTORY_END");

        const std::vector<OfflinePm> pending = repo_.TakeOfflinePms(session.nick);
        for (const auto& pm : pending) {
            SendLine(clientSocket, "PM2:" + pm.fromUser + ":" + std::to_string(pm.ts) + ":" + pm.envelopeB64);
        }
        if (!pending.empty())
            LogRuntime("PM", std::to_string(pending.size()) + " mensajes privados en cola entregados a '" +
                                 session.nick + "'.");
    }
    Broadcast(session.nick + " se unió");
    BroadcastUsers();
}

