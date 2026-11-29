// Login (SCRAM challenge/proof, AUTH_OK check) and first-login credential change.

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

namespace {

// Six ASCII digits (a TOTP code) or an "xxxxx-xxxxx" backup or enrollment
// code; nothing that could break the ':'-separated line.
bool IsSendableCode(const std::string& code) {
    if (code.empty() || code.size() > 32) return false;
    for (char c : code) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-';
        if (!ok) return false;
    }
    return true;
}

}  // namespace

void ChatClient::SetCurrentUser(const std::string& user) {
    std::lock_guard<std::mutex> lock(identityMutex_);
    currentUser_ = user;
    state_.SetCurrentIdentity(user);
}

std::string ChatClient::CurrentUser() const {
    std::lock_guard<std::mutex> lock(identityMutex_);
    return currentUser_;
}

void ChatClient::QueueAutoLogin(const std::string& user, const std::string& pass) {
    std::lock_guard<std::mutex> lock(reloginMutex_);
    queuedLoginUser_ = user;
    queuedLoginPass_ = pass;
}

bool ChatClient::ConsumeQueuedAutoLogin(std::string& user, std::string& pass) {
    std::lock_guard<std::mutex> lock(reloginMutex_);
    if (queuedLoginUser_.empty() || queuedLoginPass_.empty()) return false;
    user = queuedLoginUser_;
    pass = queuedLoginPass_;
    queuedLoginUser_.clear();
    queuedLoginPass_.clear();
    return true;
}

void ChatClient::QueueChallengeLogin(const std::string& user, const std::string& pass) {
    std::lock_guard<std::mutex> lock(reloginMutex_);
    pendingLoginUser_ = user;
    pendingLoginPass_ = pass;
}

// ---------------------------------------------------------------------------
// v2 authentication
// ---------------------------------------------------------------------------

void ChatClient::ResetAuthExchange() {
    std::lock_guard<std::mutex> lock(reloginMutex_);
    authClientNonce_.clear();
    WipeString(authExpectedServerSig_);
    authHwid_.clear();
    authVerified_.store(false);
    resumeAttempted_ = false;
}

bool ChatClient::EnsureDeviceKey() {
    std::lock_guard<std::mutex> lock(deviceKeyMutex_);
    if (deviceKeyLoaded_) return true;
    bool created = false;
    if (!river::device::LoadOrCreate(river::device::FileName(), deviceKey_, created)) return false;
    deviceKeyLoaded_ = true;
    AppendClientLog(created ? "Device key created" : "Device key loaded");
    if (created) {
        state_.AddSystemLog("SYSTEM: Clave de este equipo generada (huella " +
                            river::device::Fingerprint(deviceKey_.pub32) + ").");
    }
    return true;
}

bool ChatClient::SetPendingEnrollmentCode(const std::string& code) {
    const bool valid = code.empty() || IsSendableCode(code);
    std::lock_guard<std::mutex> lock(reloginMutex_);
    WipeString(pendingEnrollCode_);
    if (valid) pendingEnrollCode_ = code;
    return valid;
}

bool ChatClient::SendAuthProof(const std::string& challengeLine) {
    // AUTH_CHALLENGE2:<combinedNonceHex>:<saltHex>:<iter>
    const std::vector<std::string> parts = SplitByDelimiter(challengeLine, ':');
    if (parts.size() != 4) return false;
    const std::string& combined = parts[1];
    const std::string& saltHex = parts[2];
    int iterations = 0;
    if (!ParseIterations(parts[3], iterations)) return false;

    std::string user;
    std::string pass;
    std::string hwid;
    std::string clientNonce;
    std::string enrollCode;
    {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        if (pendingLoginUser_.empty() || pendingLoginPass_.empty() || authClientNonce_.empty()) return false;
        user = pendingLoginUser_;
        pass = pendingLoginPass_;
        hwid = authHwid_;
        clientNonce = authClientNonce_;
        // One challenge per AUTH_START: a replayed or second challenge fails.
        authClientNonce_.clear();
        // Single use: a refused code is not resent on the next attempt.
        enrollCode = pendingEnrollCode_;
        WipeString(pendingEnrollCode_);
    }

    bool ok = combined.size() == clientNonce.size() + 32 &&
              combined.compare(0, clientNonce.size(), clientNonce) == 0 &&
              river::scram::IsHexString(combined, combined.size()) &&
              river::scram::IsValidSaltHex(saltHex) &&
              river::scram::IsValidIterations(iterations);
    std::string proof;
    std::string expectedSig;
    std::string authMessage;
    if (ok) {
        authMessage = river::scram::BuildAuthMessage(user, hwid, clientNonce, combined, saltHex, iterations);
        ok = !authMessage.empty() &&
             river::scram::ComputeClientProof(pass, saltHex, iterations, authMessage, proof, expectedSig);
    }
    WipeString(pass);
    // The device signature covers this exchange (both nonces), so the server
    // can tell this installation apart and a captured one cannot be replayed.
    std::string devicePub;
    std::string deviceSig;
    if (ok) {
        std::lock_guard<std::mutex> lock(deviceKeyMutex_);
        ok = deviceKeyLoaded_;
        if (ok) {
            devicePub = deviceKey_.pub32;
            deviceSig = river::device::Sign(deviceKey_, river::device::LoginMessage(authMessage));
            ok = deviceSig.size() == river::device::kSignatureBytes;
        }
    }
    if (!ok) {
        WipeString(proof);
        WipeString(expectedSig);
        WipeString(enrollCode);
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        authExpectedServerSig_ = expectedSig;
    }
    WipeString(expectedSig);
    std::string line = "[AUTH_PROOF]:" + user + ":" + hwid + ":" + combined + ":" +
                       river::base64::EncodeString(proof) + ":" + river::base64::EncodeString(devicePub) + ":" +
                       river::base64::EncodeString(deviceSig);
    if (!enrollCode.empty()) line += ":" + enrollCode;
    const bool sent = SendRawLine(line) >= 0;
    WipeString(proof);
    WipeString(line);
    WipeString(enrollCode);
    return sent;
}

bool ChatClient::VerifyAuthOk(const std::string& line) {
    std::string expected;
    {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        expected = authExpectedServerSig_;
        WipeString(authExpectedServerSig_);
    }
    if (expected.empty()) return false;
    std::string received;
    const bool ok = river::base64::DecodeToString(line.substr(8), received) &&
                    river::scram::VerifyServerSignature(expected, received);
    WipeString(expected);
    if (ok) {
        authVerified_.store(true);
        // The server accepted this device (known or just enrolled).
        state_.SetNeedsEnrollmentCode(false);
    }
    return ok;
}

void ChatClient::FailAuthFatal(const UiText& reason) {
    AppendClientLog("Auth fatal");
    // Never retry these credentials automatically against a server that could
    // not prove it knows them.
    ForgetSessionCredentials();
    QueueAutoLogin("", "");
    ResetAuthExchange();
    // Sticky until the user submits a new login; the next reconnect waits
    // kFatalAuthBackoffSeconds instead of hammering the server.
    SetStickyAuthError(reason);
    backoffCancel_.store(false);
    reconnectDelaySeconds_.store(kFatalAuthBackoffSeconds);
    state_.SetAuthenticated(false);
    state_.SetAuthActionPending(false);
    state_.SetCredentialChangePending(false);
    state_.SetMustChangeCredentials(false);
    state_.SetLastError(reason);
    state_.AddSystemLog("SYSTEM: " + reason.es);
    DetachCurrentSocket(false);  // ReceiveLoop stops; NetworkLoop closes the descriptor
}

void ChatClient::SetStickyAuthError(const UiText& reason) {
    std::lock_guard<std::mutex> lock(reloginMutex_);
    stickyAuthError_ = reason;
}

void ChatClient::ApplyStickyAuthError() {
    UiText reason;
    {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        reason = stickyAuthError_;
    }
    if (!reason.empty()) state_.SetLastError(reason);
}

bool ChatClient::SendLogin(const std::string& user, const std::string& pass) {
    SetCurrentUser(user);
    // A new login attempt replaces a sticky fatal-auth reason and ends the backoff.
    SetStickyAuthError("");
    backoffCancel_.store(true);
    state_.ClearLastError();
    state_.SetCredentialChangePending(false);
    AppendClientLog("SendLogin");
    if (bannerState_.load() == 2) {
        state_.SetAuthActionPending(false);
        state_.SetLastError(UiText(kIncompatibleServerErrorEn, kIncompatibleServerError));
        return false;
    }
    if (user.empty() || user.size() > 64 || user.find_first_of(":|\r\n") != std::string::npos || pass.empty()) {
        state_.SetAuthActionPending(false);
        state_.SetLastError(UiText("Invalid ID or key.", "Identificador o clave invalidos."));
        return false;
    }
    // Every login is signed with the device key: without it the proof is
    // never sent (a corrupt file is left for the user to inspect).
    if (!EnsureDeviceKey()) {
        state_.SetAuthActionPending(false);
        state_.SetLastError(UiText(std::string("The device key file ") + river::device::FileName() +
                                       " is damaged. Restore it from a backup, or delete it and ask the admin "
                                       "for an enrollment code (/newdevice).",
                                   std::string("El archivo de clave del equipo ") + river::device::FileName() +
                                       " esta danado. Restauralo desde una copia, o borralo y pide al admin un "
                                       "codigo de alta (/newdevice)."));
        return false;
    }
    state_.SetAuthActionPending(true);
    state_.SetConnectionState(ConnState::AUTHENTICATING);
    state_.SetStatusDetail(UiText("Authenticating credentials...", "Autenticando credenciales..."));
    if (bannerState_.load() == 0) {
        // The server has not confirmed PROTO=2 yet: log in once its banner arrives.
        QueueAutoLogin(user, pass);
        state_.SetStatusDetail(UiText("Waiting for the server banner...", "Esperando banner del servidor..."));
        return true;
    }

    QueueChallengeLogin(user, pass);
    const std::string nonce = river::scram::RandomNonceHex(16);
    const std::string hwid = MakeStableMachineId();
    {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        authClientNonce_ = nonce;
        WipeString(authExpectedServerSig_);
        authHwid_ = hwid;
    }
    authVerified_.store(false);
    if (nonce.empty() || hwid.find_first_of(":|") != std::string::npos ||
        SendRawLine("[AUTH_START]:2:" + user + ":" + hwid + ":" + nonce + "\n") < 0) {
        state_.SetAuthActionPending(false);
        state_.SetLastError(UiText("No channel available to send the login.",
                                   "No hay canal disponible para enviar el login."));
        state_.SetStatusDetail(UiText("No active link to the server.", "Sin enlace activo hacia el servidor."));
        return false;
    }
    return true;
}

bool ChatClient::SendFirstLoginChange(const std::string& newUser, const std::string& newPass) {
    state_.ClearLastError();
    if (!IsValidUsername(newUser)) {
        state_.SetLastError(UiText("Invalid ID: 3-24 characters (letters, digits, '_' or '-').",
                                   "Identificador invalido: 3-24 caracteres (letras, numeros, '_' o '-')."));
        return false;
    }
    if (!IsStrongEnoughPassword(newPass)) {
        state_.SetLastError(UiText("Key too weak: use 12 to 128 characters and do not include ':'.",
                                   "Clave demasiado debil: usa entre 12 y 128 caracteres y no incluyas ':'."));
        return false;
    }
    if (!authVerified_.load()) {
        state_.SetLastError(UiText("No verified authentication to update the credentials.",
                                   "No hay una autenticacion verificada para actualizar credenciales."));
        return false;
    }
    // The password never leaves the client: only the SCRAM credential is sent.
    river::scram::Credential credential;
    if (!river::scram::MakeCredential(newPass, credential)) {
        state_.SetLastError(UiText("Could not derive the new credential.", "No se pudo derivar la nueva credencial."));
        return false;
    }
    state_.SetCredentialChangePending(true);
    state_.SetConnectionState(ConnState::UPDATING_CREDENTIALS);
    state_.SetStatusDetail(UiText("Updating the initial identity...", "Actualizando identidad inicial..."));
    QueueAutoLogin(newUser, newPass);
    if (SendRawLine("[CHANGE2]:" + newUser + ":" + credential.saltHex + ":" +
                    std::to_string(credential.iterations) + ":" + credential.storedKeyHex + ":" +
                    credential.serverKeyHex + "\n") < 0) {
        state_.SetCredentialChangePending(false);
        QueueAutoLogin("", "");
        state_.SetLastError(UiText("Could not send the initial credential change.",
                                   "No se pudo enviar el cambio inicial de credenciales."));
        state_.SetStatusDetail(UiText("No active link to the server.", "Sin enlace activo hacia el servidor."));
        return false;
    }
    return true;
}

// ---- Two-factor authentication -------------------------------------------------

bool ChatClient::SendTotpCode(const std::string& code, bool backupCode) {
    // Only after a verified AUTH_OK: a fake server never sees the code.
    if (!authVerified_.load() || !IsSendableCode(code)) {
        state_.SetLastError(UiText("Invalid code.", "Codigo invalido."));
        return false;
    }
    state_.SetAuthActionPending(true);
    state_.ClearLastError();
    state_.SetStatusDetail(UiText("Verifying the second factor...", "Verificando el segundo factor..."));
    return SendRawLine(std::string("[AUTH_TOTP]:") + (backupCode ? "backup:" : "") + code + "\n") >= 0;
}

bool ChatClient::BeginTotpSetup() {
    return SendRawLine("[TOTP_SETUP]\n") >= 0;
}

bool ChatClient::ConfirmTotpSetup(const std::string& code) {
    if (!IsSendableCode(code)) return false;
    return SendRawLine("[TOTP_CONFIRM]:" + code + "\n") >= 0;
}

bool ChatClient::DisableTotp(const std::string& code) {
    if (!IsSendableCode(code)) return false;
    // Six digits: authenticator code; anything else: a backup code.
    const bool sixDigits = code.size() == 6 && code.find_first_not_of("0123456789") == std::string::npos;
    return SendRawLine(std::string("[TOTP_DISABLE]:") + (sixDigits ? "" : "backup:") + code + "\n") >= 0;
}
