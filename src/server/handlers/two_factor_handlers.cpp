// Two-factor authentication: the [AUTH_TOTP] login step, /2fa on|off for the
// account owner, resume tokens for automatic reconnects, and the admin policy.

#include <cstdlib>
#include <ctime>
#include <string>
#include <vector>

#include "common/protocol/messages.h"
#include "common/protocol/wire.h"
#include "common/security_utils.h"
#include "common/totp.h"
#include "server/chat_server.h"
#include "src/server/server_internal.h"

using namespace river::protocol;
using namespace river::server_detail;

namespace {

constexpr const char kWrongCodeNotice[] = "SYSTEM: CODIGO 2FA INCORRECTO.";

std::string Join(const std::vector<std::string>& items, char separator) {
    std::string out;
    for (const std::string& item : items) {
        if (!out.empty()) out.push_back(separator);
        out += item;
    }
    return out;
}

}  // namespace

bool ChatServer::AdminMustEnableTwoFactor(const std::string& adminNick) {
    const char* policy = std::getenv("THE_RIVER_ADMIN_2FA");
    if (policy != nullptr && std::string(policy) == "optional") return false;
    return !repo_.HasTotp(adminNick);
}

void ChatServer::SendResumeToken(Connection& conn) {
    const std::string token = RandomHex(32);
    if (token.size() == 64 && repo_.IssueResumeToken(conn.nick, conn.hwid, token))
        SendLine(conn.socket, "RESUME:" + token);
}

ChatServer::Flow ChatServer::OnAuthTotp(Connection& conn, const std::string& args) {
    AuthTotp msg;
    bool ok = false;
    if (ParseAuthTotp(args, msg)) {
        switch (msg.kind) {
            case AuthTotp::Kind::Code: {
                std::string secret;
                long long lastStep = 0;
                std::int64_t step = 0;
                ok = repo_.GetTotp(conn.nick, secret, lastStep) &&
                     river::totp::Verify(secret, msg.value, static_cast<std::int64_t>(NowUnix()), lastStep, step) &&
                     repo_.AcceptTotpStep(conn.nick, step);  // atomic: a code works once
                break;
            }
            case AuthTotp::Kind::Backup:
                ok = repo_.ConsumeBackupCode(conn.nick, river::totp::NormalizeBackupCode(msg.value));
                if (ok) {
                    LogRuntime("SEC", "Codigo de respaldo 2FA usado por '" + conn.nick + "'.");
                    SendLine(conn.socket, "SYSTEM: Codigo de respaldo usado. Quedan " +
                                              std::to_string(repo_.RemainingBackupCodes(conn.nick)) + ".");
                }
                break;
            case AuthTotp::Kind::Resume:
                ok = repo_.ConsumeResumeToken(conn.nick, conn.hwid, msg.value);
                break;
        }
    }
    if (!ok) {
        // Same throttle as failed passwords: guessing codes is slowed per user.
        const std::string userKey = ToLowerAscii(conn.nick);
        RecordLoginFailure(userKey);
        const int delay = FailureDelayMillis(userKey);
        if (delay > 0) ThrottleSleep(delay);
        if (++conn.failedTwoFactor >= kMaxFailedProofsPerConnection) return CloseWith(conn, kWrongCodeNotice);
        SendLine(conn.socket, kWrongCodeNotice);
        return Flow::Continue;
    }

    conn.twoFactorPending = false;
    SendResumeToken(conn);  // single use: every 2FA login rotates it
    if (conn.firstLoginAfterTwoFactor) {
        SendLine(conn.socket, "SYSTEM: FIRST LOGIN. CHANGE REQUIRED.");
        conn.firstLoginPending = true;
        SetPhase(conn.self, kPhaseFirstLogin);
    } else {
        StartAuthenticatedSession(conn, false);
    }
    return Flow::Continue;
}

ChatServer::Flow ChatServer::OnTotpSetup(Connection& conn, const std::string&) {
    if (repo_.HasTotp(conn.nick)) {
        SendLine(conn.socket, "SYSTEM: 2FA ya esta activa. Usa /2fa off para desactivarla.");
        return Flow::Continue;
    }
    // Kept only in this connection until confirmed with a valid code.
    conn.pendingTotpSecret = river::totp::NewSecret();
    if (conn.pendingTotpSecret.empty()) {
        SendLine(conn.socket, "SYSTEM: No se pudo generar el secreto 2FA.");
        return Flow::Continue;
    }
    SendLine(conn.socket, "TOTP_SETUP:" + river::totp::Base32Encode(conn.pendingTotpSecret));
    return Flow::Continue;
}

ChatServer::Flow ChatServer::OnTotpConfirm(Connection& conn, const std::string& args) {
    if (conn.pendingTotpSecret.empty()) {
        SendLine(conn.socket, "SYSTEM: Primero usa /2fa on.");
        return Flow::Continue;
    }
    std::int64_t step = 0;
    if (!river::totp::Verify(conn.pendingTotpSecret, args, static_cast<std::int64_t>(NowUnix()), 0, step)) {
        SendLine(conn.socket, kWrongCodeNotice);
        return Flow::Continue;
    }
    std::vector<std::string> shown;
    std::vector<std::string> normalized;
    for (int i = 0; i < UserRepository::kTotpBackupCodes; ++i) {
        const std::string code = river::totp::NewBackupCode();
        if (code.empty()) break;
        shown.push_back(code);
        normalized.push_back(river::totp::NormalizeBackupCode(code));
    }
    if (shown.size() != static_cast<std::size_t>(UserRepository::kTotpBackupCodes) ||
        !repo_.EnableTotp(conn.nick, conn.pendingTotpSecret, step, normalized)) {
        SendLine(conn.socket, "SYSTEM: No se pudo activar 2FA.");
        return Flow::Continue;
    }
    conn.pendingTotpSecret.clear();
    LogRuntime("SEC", "2FA activada para '" + conn.nick + "'.");
    // Shown once; the server keeps only their hashes.
    SendLine(conn.socket, "TOTP_BACKUP:" + Join(shown, ','));
    // The token goes before the notice: a client that reacts to the notice
    // (e.g. logs out right away) has already stored it.
    SendResumeToken(conn);
    SendLine(conn.socket, "SYSTEM: 2FA ACTIVADA.");
    return Flow::Continue;
}

ChatServer::Flow ChatServer::OnTotpDisable(Connection& conn, const std::string& args) {
    AuthTotp msg;
    bool ok = false;
    if (ParseAuthTotp(args, msg)) {
        if (msg.kind == AuthTotp::Kind::Code) {
            std::string secret;
            long long lastStep = 0;
            std::int64_t step = 0;
            ok = repo_.GetTotp(conn.nick, secret, lastStep) &&
                 river::totp::Verify(secret, msg.value, static_cast<std::int64_t>(NowUnix()), lastStep, step) &&
                 repo_.AcceptTotpStep(conn.nick, step);
        } else if (msg.kind == AuthTotp::Kind::Backup) {
            ok = repo_.ConsumeBackupCode(conn.nick, river::totp::NormalizeBackupCode(msg.value));
        }
    }
    if (!ok || !repo_.DisableTotp(conn.nick)) {
        SendLine(conn.socket, kWrongCodeNotice);
        return Flow::Continue;
    }
    LogRuntime("SEC", "2FA desactivada por '" + conn.nick + "'.");
    SendLine(conn.socket, "SYSTEM: 2FA DESACTIVADA.");
    return Flow::Continue;
}

ChatServer::Flow ChatServer::OnLogout(Connection& conn, const std::string&) {
    // An explicit logout ends this device's resumable session.
    repo_.RevokeResumeTokensFor(conn.nick, conn.hwid);
    return Flow::Continue;
}
