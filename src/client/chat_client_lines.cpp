// Routing of server text lines (kLineRoutes) and one handler per line kind.
// Runs on the receive thread only.

#include "client/chat_client.h"

#include <chrono>
#include <mutex>
#include <string>

#include "common/totp.h"
#include "src/client/chat_client_internal.h"

using namespace river::client_detail;

// Checked in order; the first match wins. Order matters for notices whose
// token contains another one ("ACTUALIZADO. RECONECTA" before "ACTUALIZADO").
// Notices only match lines starting with "SYSTEM:" (IsSystemNotice).
const ChatClient::LineRoute ChatClient::kLineRoutes[] = {
    {LineMatch::Exact, "PING", "PING", &ChatClient::OnPingLine},
    {LineMatch::Exact, "PONG", nullptr, &ChatClient::OnPongLine},
    {LineMatch::Prefix, "MSG:", "MSG", &ChatClient::OnRoomMessageLine},
    {LineMatch::Prefix, "HIST:", "HIST", &ChatClient::OnHistoryMessageLine},
    {LineMatch::Prefix, "HISTORY_BEGIN:", "HISTORY_BEGIN", &ChatClient::OnHistoryBeginLine},
    {LineMatch::Exact, "HISTORY_END", "HISTORY_END", &ChatClient::OnHistoryEndLine},
    {LineMatch::Prefix, "PM2:", "PM2", &ChatClient::OnPm2Line},
    {LineMatch::Prefix, "PMX:", "PMX", &ChatClient::OnPmxLine},
    {LineMatch::Prefix, "KEY:", "KEY", &ChatClient::OnKeyLine},
    {LineMatch::Prefix, "KEY_CHANGED:", "KEY_CHANGED", &ChatClient::OnKeyChangedLine},
    {LineMatch::Prefix, "ATTACH2:", "ATTACH2", &ChatClient::OnAttachOfferLine},
    {LineMatch::Prefix, "AUTH_CHALLENGE2:", "AUTH_CHALLENGE2", &ChatClient::OnAuthChallengeLine},
    {LineMatch::Prefix, "AUTH_OK:", "AUTH_OK", &ChatClient::OnAuthOkLine},
    {LineMatch::Notice, "FIRST LOGIN", "FIRST LOGIN", &ChatClient::OnFirstLoginNotice},
    {LineMatch::Notice, "ACCESO CONCEDIDO", "ACCESO CONCEDIDO", &ChatClient::OnAccessGrantedNotice},
    {LineMatch::Prefix, "SESSION:", "SESSION", &ChatClient::OnSessionLine},
    {LineMatch::Notice, "UPLINK ESTABLISHED", "UPLINK ESTABLISHED", &ChatClient::OnUplinkBanner},
    {LineMatch::Notice, "CLIENTE OBSOLETO", "CLIENTE OBSOLETO", &ChatClient::OnObsoleteClientNotice},
    {LineMatch::Notice, "ACTUALIZADO. RECONECTA", "ACTUALIZADO", &ChatClient::OnUpdatedReconnectNotice},
    {LineMatch::Notice, "ACTUALIZADO", "ACTUALIZADO SIMPLE", &ChatClient::OnUpdatedNotice},
    {LineMatch::Notice, "CREDENCIALES INCORRECTAS", "CREDENCIALES INCORRECTAS", &ChatClient::OnBadCredentialsNotice},
    {LineMatch::Notice, "HWID NO RECONOCIDO", "HWID NO RECONOCIDO", &ChatClient::OnHwidMismatchNotice},
    {LineMatch::Notice, "DISPOSITIVO NO AUTORIZADO", "DISPOSITIVO NO AUTORIZADO", &ChatClient::OnDeviceUnauthorizedNotice},
    {LineMatch::Notice, "ACCESO BLOQUEADO", "ACCESO BLOQUEADO", &ChatClient::OnAccessBlockedNotice},
    {LineMatch::Notice, "KICKED BY ADMIN", "SESSION TERMINATED", &ChatClient::OnSessionTerminatedNotice},
    {LineMatch::Notice, "SESION REEMPLAZADA", "SESSION TERMINATED", &ChatClient::OnSessionTerminatedNotice},
    {LineMatch::Notice, "ERROR ACTUALIZANDO USUARIO", "ERROR ACTUALIZANDO USUARIO", &ChatClient::OnChangeFailedNotice},
    {LineMatch::Notice, "LIMITE DE CONSULTAS DE CLAVES EXCEDIDO", "KEY LOOKUP LIMIT", &ChatClient::OnKeyLookupLimitNotice},
    {LineMatch::Notice, "TIEMPO DE AUTENTICACION AGOTADO", "SERVER CLOSE NOTICE", &ChatClient::OnServerCloseNotice},
    {LineMatch::Notice, "LIMITE DE TRAFICO EXCEDIDO", "SERVER CLOSE NOTICE", &ChatClient::OnServerCloseNotice},
    {LineMatch::Notice, "CLAVE PUBLICA RECHAZADA", "KEY REJECTED", &ChatClient::OnKeyRejectedNotice},
    // Routine confirmation of our own [KEY_SET]: nothing for the user to do.
    {LineMatch::Notice, "CLAVE PUBLICA REGISTRADA", "KEY REGISTERED", &ChatClient::OnSilentNotice},
    {LineMatch::Notice, "2FA REQUIRED", "2FA REQUIRED", &ChatClient::OnTwoFactorRequiredNotice},
    {LineMatch::Notice, "CODIGO 2FA INCORRECTO", "2FA WRONG CODE", &ChatClient::OnWrongTotpNotice},
    {LineMatch::Prefix, "TOTP_SETUP:", "TOTP_SETUP", &ChatClient::OnTotpSetupLine},
    {LineMatch::Prefix, "TOTP_BACKUP:", "TOTP_BACKUP", &ChatClient::OnTotpBackupLine},
    {LineMatch::Prefix, "RESUME:", "RESUME", &ChatClient::OnResumeTokenLine},
    {LineMatch::Notice, "2FA ACTIVADA", "2FA ON", &ChatClient::OnTwoFactorChangedNotice},
    {LineMatch::Notice, "2FA DESACTIVADA", "2FA OFF", &ChatClient::OnTwoFactorChangedNotice},
};

ChatClient::LineFlow ChatClient::DispatchServerLine(const std::string& line) {
    for (const LineRoute& route : kLineRoutes) {
        std::string rest;
        bool matched = false;
        switch (route.match) {
            case LineMatch::Exact: matched = line == route.token; break;
            case LineMatch::Prefix:
                matched = line.rfind(route.token, 0) == 0;
                if (matched) rest = line.substr(std::char_traits<char>::length(route.token));
                break;
            case LineMatch::Notice: matched = IsSystemNotice(line, route.token); break;
        }
        if (!matched) continue;
        if (route.logName != nullptr) AppendClientLog(std::string("ReceiveLoop line=") + route.logName);
        return (this->*route.handler)(line, rest);
    }
    AppendClientLog("ReceiveLoop line=UNHANDLED");
    state_.AddIncomingWireMessage(line);
    return LineFlow::Continue;
}

// ---- Data lines ----------------------------------------------------------------

ChatClient::LineFlow ChatClient::OnPingLine(const std::string&, const std::string&) {
    SendRawLine("PONG\n");
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnPongLine(const std::string&, const std::string&) {
    HandleServerPong();
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnRoomMessageLine(const std::string&, const std::string& rest) {
    HandleRoomLine(rest, false);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnHistoryMessageLine(const std::string&, const std::string& rest) {
    HandleRoomLine(rest, true);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnHistoryBeginLine(const std::string&, const std::string&) {
    inHistory_ = true;
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnHistoryEndLine(const std::string&, const std::string&) {
    inHistory_ = false;
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnPm2Line(const std::string&, const std::string& rest) {
    HandleIncomingSealed(rest, false);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnPmxLine(const std::string&, const std::string& rest) {
    HandleIncomingSealed(rest, true);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnKeyLine(const std::string&, const std::string& rest) {
    HandleKeyReply(rest);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnKeyChangedLine(const std::string&, const std::string& rest) {
    HandleKeyChanged(rest);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnAttachOfferLine(const std::string& line, const std::string&) {
    HandleAttachmentBroadcast(line);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnSessionLine(const std::string&, const std::string&) {
    state_.SetStatusDetail(UiText("Secure session active.", "Sesion segura activa."));
    return LineFlow::Continue;
}

// ---- Authentication ------------------------------------------------------------

ChatClient::LineFlow ChatClient::OnAuthChallengeLine(const std::string& line, const std::string&) {
    if (SendAuthProof(line)) return LineFlow::Continue;
    FailAuthFatal(UiText("Could not complete the authentication challenge.",
                         "No se pudo completar el reto de autenticacion."));
    return LineFlow::Disconnect;
}

ChatClient::LineFlow ChatClient::OnAuthOkLine(const std::string& line, const std::string&) {
    if (VerifyAuthOk(line)) return LineFlow::Continue;
    FailAuthFatal(UiText("Invalid server signature: mutual authentication failed. Connection closed.",
                         "Firma del servidor invalida: autenticacion mutua fallida. Conexion cerrada."));
    return LineFlow::Disconnect;
}

// FIRST LOGIN / ACCESO CONCEDIDO are only trusted after a verified AUTH_OK.
ChatClient::LineFlow ChatClient::RejectUnprovenServer() {
    FailAuthFatal(UiText("The server did not prove its identity (no valid AUTH_OK). Connection closed.",
                         "El servidor no verifico su identidad (falta AUTH_OK valido). Conexion cerrada."));
    return LineFlow::Disconnect;
}

ChatClient::LineFlow ChatClient::OnFirstLoginNotice(const std::string&, const std::string&) {
    if (!authVerified_.load()) return RejectUnprovenServer();
    state_.SetAuthActionPending(false);
    state_.SetCredentialChangePending(false);
    state_.SetMustChangeCredentials(true);
    state_.SetConnectionState(ConnState::FIRST_LOGIN_REQUIRED);
    state_.SetStatusDetail(UiText("First access detected. You must change ID and key.",
                                  "Primer acceso detectado. Debes cambiar el ID y la clave."));
    state_.ClearLastError();
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnAccessGrantedNotice(const std::string&, const std::string&) {
    if (!authVerified_.load()) return RejectUnprovenServer();
    // Credentials the identity file is protected with (new ones after a
    // first-login change, plus the old ones to migrate the existing file).
    std::string loginUser;
    std::string loginPass;
    std::string oldUser;
    std::string oldPass;
    {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        if (!queuedLoginUser_.empty() && !queuedLoginPass_.empty()) {
            loginUser = queuedLoginUser_;
            loginPass = queuedLoginPass_;
            oldUser = pendingLoginUser_;
            oldPass = pendingLoginPass_;
        } else {
            loginUser = pendingLoginUser_;
            loginPass = pendingLoginPass_;
        }
    }
    RememberSessionCredentials();
    if (!loginUser.empty()) SetCurrentUser(loginUser);
    QueueAutoLogin("", "");
    state_.SetAuthenticated(true);
    state_.SetMustChangeCredentials(false);
    state_.SetAuthActionPending(false);
    state_.SetCredentialChangePending(false);
    state_.SetConnectionState(ConnState::AUTHENTICATED);
    state_.SetStatusDetail(UiText("Secure channel authenticated.", "Canal seguro autenticado."));
    state_.ClearLastError();
    if (LoadOrCreateIdentity(loginUser, loginPass, oldUser, oldPass)) {
        PublishIdentityKey();
    } else {
        state_.SetLastError(UiText("Could not prepare the identity key: private messages will not be available.",
                                   "No se pudo preparar la clave de identidad: los mensajes privados no estaran disponibles."));
    }
    WipeString(loginPass);
    WipeString(oldPass);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnUplinkBanner(const std::string& line, const std::string&) {
    state_.SetConnectionState(ConnState::TOR_READY);
    if (!BannerHasProto2(line)) {
        AppendClientLog("ReceiveLoop incompatible protocol");
        bannerState_.store(2);
        SetStickyAuthError(UiText(kIncompatibleServerErrorEn, kIncompatibleServerError));
        backoffCancel_.store(false);
        reconnectDelaySeconds_.store(kFatalAuthBackoffSeconds);  // if the server drops us, do not hammer it
        state_.SetAuthActionPending(false);
        state_.SetStatusDetail(UiText("Incompatible server.", "Servidor incompatible."));
        state_.SetLastError(UiText(kIncompatibleServerErrorEn, kIncompatibleServerError));
        state_.AddSystemLog(std::string("SYSTEM: ") + kIncompatibleServerError);
        return LineFlow::Continue;
    }
    bannerState_.store(1);
    state_.SetStatusDetail(UiText("Tor channel established. Waiting for login.",
                                  "Canal Tor establecido. Esperando login."));
    state_.ClearLastError();
    ApplyStickyAuthError();
    {
        // Keep the reason for a forced disconnect visible on the login screen.
        std::lock_guard<std::mutex> lock(reloginMutex_);
        if (!disconnectNotice_.empty()) {
            state_.SetLastError(disconnectNotice_);
            disconnectNotice_.clear();
        }
    }
    std::string queuedUser;
    std::string queuedPass;
    if (ConsumeQueuedAutoLogin(queuedUser, queuedPass)) {
        AppendClientLog("ReceiveLoop auto-login");
        SendLogin(queuedUser, queuedPass);
    } else if (ConsumeRememberedCredentials(queuedUser, queuedPass)) {
        AppendClientLog("ReceiveLoop session-resume");
        state_.AddSystemLog("SYSTEM: Enlace restablecido. Reautenticando como " + queuedUser + "...");
        SendLogin(queuedUser, queuedPass);
    }
    WipeString(queuedPass);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnObsoleteClientNotice(const std::string& line, const std::string&) {
    // The server closes the link; do not keep re-sending credentials to it.
    state_.AddSystemLog(line);
    FailAuthFatal(UiText("The server rejected this client as obsolete (protocol 2).",
                         "El servidor rechazo este cliente como obsoleto (protocolo 2)."));
    return LineFlow::Disconnect;
}

ChatClient::LineFlow ChatClient::OnUpdatedReconnectNotice(const std::string&, const std::string&) {
    state_.SetMustChangeCredentials(false);
    state_.SetAuthActionPending(false);
    state_.SetCredentialChangePending(false);
    state_.SetConnectionState(ConnState::RECONNECTING);
    state_.SetStatusDetail(UiText("Credentials updated. Re-authenticating as soon as the channel is ready again...",
                                  "Credenciales actualizadas. Reautenticando en cuanto el canal vuelva a estar listo..."));
    state_.ClearLastError();
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnUpdatedNotice(const std::string&, const std::string&) {
    state_.SetMustChangeCredentials(false);
    state_.SetAuthActionPending(false);
    state_.SetCredentialChangePending(false);
    state_.SetStatusDetail(UiText("Credentials updated. Completing access...",
                                  "Credenciales actualizadas. Finalizando acceso..."));
    state_.ClearLastError();
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnBadCredentialsNotice(const std::string&, const std::string&) {
    ForgetSessionCredentials();
    ResetAuthExchange();
    state_.SetAuthActionPending(false);
    state_.SetConnectionState(ConnState::TOR_READY);
    state_.SetStatusDetail(UiText("Tor channel ready. Waiting for new credentials.",
                                  "Canal Tor listo. Esperando nuevas credenciales."));
    state_.SetLastError(UiText("Incorrect credentials.", "Credenciales incorrectas."));
    state_.AddSystemLog("SYSTEM: CREDENCIALES INCORRECTAS.");
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnHwidMismatchNotice(const std::string&, const std::string&) {
    ForgetSessionCredentials();
    ResetAuthExchange();
    state_.SetAuthActionPending(false);
    state_.SetConnectionState(ConnState::TOR_READY);
    state_.SetStatusDetail(UiText("Tor channel ready. Access denied for this HWID.",
                                  "Canal Tor listo. Acceso denegado por HWID."));
    state_.SetLastError(UiText("This machine does not match the authorized HWID.",
                               "Esta maquina no coincide con el HWID autorizado."));
    state_.AddSystemLog("SYSTEM: HWID NO RECONOCIDO.");
    return LineFlow::Continue;
}

// Right password, but this installation's device key is not enrolled for the
// account. The link stays open: the next login (with the admin's /newdevice
// code) starts a fresh AUTH_START on it. "Equipo registrado ..." after a
// successful enrollment needs no route: it lands in the feed as a notice.
ChatClient::LineFlow ChatClient::OnDeviceUnauthorizedNotice(const std::string&, const std::string&) {
    ForgetSessionCredentials();
    ResetAuthExchange();
    state_.SetAuthActionPending(false);
    state_.SetConnectionState(ConnState::TOR_READY);
    state_.SetNeedsEnrollmentCode(true);
    state_.SetStatusDetail(UiText("Tor channel ready. This device is not registered.",
                                  "Canal Tor listo. Este equipo no esta registrado."));
    state_.SetLastError(UiText("This device is not registered for the account. Ask the admin for an enrollment "
                               "code (/newdevice) and type it below.",
                               "Este equipo no esta registrado para la cuenta. Pide al admin un codigo de alta "
                               "(/newdevice) y escribelo abajo."));
    state_.AddSystemLog("SYSTEM: DISPOSITIVO NO AUTORIZADO.");
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnAccessBlockedNotice(const std::string& line, const std::string&) {
    ForgetSessionCredentials();
    ResetAuthExchange();
    if (state_.IsAuthenticated()) {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        disconnectNotice_ = ServerNoticeText(line.substr(8));
    }
    state_.SetAuthActionPending(false);
    state_.SetCredentialChangePending(false);
    state_.SetConnectionState(ConnState::TOR_READY);
    state_.SetStatusDetail(UiText("Tor channel ready. Access blocked.", "Canal Tor listo. Acceso bloqueado."));
    state_.SetLastError(UiText("Access blocked for this machine.", "Acceso bloqueado para esta maquina."));
    state_.AddSystemLog("SYSTEM: ACCESO BLOQUEADO.");
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnChangeFailedNotice(const std::string&, const std::string&) {
    QueueAutoLogin("", "");
    state_.SetCredentialChangePending(false);
    state_.SetConnectionState(ConnState::FIRST_LOGIN_REQUIRED);
    state_.SetStatusDetail(UiText("Could not complete the initial update.",
                                  "No se pudo completar la actualizacion inicial."));
    state_.SetLastError(UiText("Could not update the user or key.",
                               "No se pudo actualizar el usuario o la clave."));
    state_.AddSystemLog("SYSTEM: ERROR ACTUALIZANDO USUARIO.");
    return LineFlow::Continue;
}

// ---- Session and server limits -------------------------------------------------

ChatClient::LineFlow ChatClient::OnSessionTerminatedNotice(const std::string& line, const std::string&) {
    // Do not silently fight the admin or a newer session of the same identity.
    ForgetSessionCredentials();
    {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        disconnectNotice_ = ServerNoticeText(line.substr(8));
    }
    state_.SetLastError(ServerNoticeText(line.substr(8)));
    state_.AddSystemLog(line);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnKeyLookupLimitNotice(const std::string&, const std::string&) {
    // Unanswered names stay in flight (not keyless) and are retried later.
    std::lock_guard<std::mutex> lock(peerMutex_);
    if (!keyRetryPending_) {
        keyRetryPending_ = true;
        keyRetryAt_ = std::chrono::steady_clock::now() + std::chrono::seconds(kKeyLookupRetrySeconds);
    }
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnServerCloseNotice(const std::string& line, const std::string&) {
    // The server closes the link: show why, and wait a little before
    // reconnecting instead of spinning.
    const std::string reason = line.substr(8);
    {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        disconnectNotice_ = ServerNoticeText(reason);
    }
    backoffCancel_.store(false);
    reconnectDelaySeconds_.store(kTransientBackoffSeconds);
    state_.SetAuthActionPending(false);
    state_.SetCredentialChangePending(false);
    state_.SetLastError(ServerNoticeText(reason));
    state_.AddSystemLog(line);
    return LineFlow::Disconnect;
}

ChatClient::LineFlow ChatClient::OnKeyRejectedNotice(const std::string& line, const std::string&) {
    state_.SetLastError(UiText("The server rejected the public key.", "El servidor rechazo la clave publica."));
    state_.AddSystemLog(line);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnSilentNotice(const std::string&, const std::string&) {
    return LineFlow::Continue;
}

// ---- Two-factor authentication -------------------------------------------------

ChatClient::LineFlow ChatClient::OnTwoFactorRequiredNotice(const std::string&, const std::string&) {
    if (!authVerified_.load()) return RejectUnprovenServer();
    // Automatic reconnect: answer with the single-use resume token once.
    std::string token;
    {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        if (!resumeAttempted_ && !resumeToken_.empty()) {
            token = resumeToken_;
            WipeString(resumeToken_);
            resumeAttempted_ = true;
        }
    }
    if (!token.empty()) {
        AppendClientLog("ReceiveLoop 2FA resume");
        const bool sent = SendRawLine("[AUTH_TOTP]:resume:" + token + "\n") >= 0;
        WipeString(token);
        if (sent) return LineFlow::Continue;
    }
    state_.SetAuthActionPending(false);
    state_.SetConnectionState(ConnState::TWO_FACTOR_REQUIRED);
    state_.SetStatusDetail(UiText("Enter the 6-digit code from your authenticator app.",
                                  "Escribe el codigo de 6 digitos de tu app de autenticacion."));
    state_.ClearLastError();
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnWrongTotpNotice(const std::string& line, const std::string&) {
    if (state_.IsAuthenticated()) {
        // /2fa on confirm or /2fa off with a wrong code.
        state_.AddSystemLog(line);
        state_.SetLastError(UiText("Incorrect 2FA code.", "Codigo 2FA incorrecto."));
        return LineFlow::Continue;
    }
    state_.SetAuthActionPending(false);
    state_.SetConnectionState(ConnState::TWO_FACTOR_REQUIRED);
    state_.SetStatusDetail(UiText("Enter the 6-digit code from your authenticator app.",
                                  "Escribe el codigo de 6 digitos de tu app de autenticacion."));
    state_.SetLastError(UiText("Incorrect or expired code. Try again.", "Codigo incorrecto o caducado. Intentalo de nuevo."));
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnTotpSetupLine(const std::string&, const std::string& rest) {
    std::string secret;
    if (!river::totp::Base32Decode(rest, secret) || secret.size() < 10) return LineFlow::Continue;
    TwoFactorSetup setup;
    setup.active = true;
    setup.secretBase32 = rest;
    setup.provisioningUri = river::totp::ProvisioningUri("TheRiver", CurrentUser(), rest);
    state_.SetTwoFactorSetup(setup);
    WipeString(secret);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnTotpBackupLine(const std::string&, const std::string& rest) {
    TwoFactorSetup setup = state_.GetTwoFactorSetup();
    setup.active = true;
    setup.backupCodes.clear();
    std::size_t start = 0;
    while (start <= rest.size() && setup.backupCodes.size() < 16) {
        std::size_t comma = rest.find(',', start);
        if (comma == std::string::npos) comma = rest.size();
        if (comma > start) setup.backupCodes.push_back(rest.substr(start, comma - start));
        start = comma + 1;
    }
    WipeString(setup.secretBase32);
    setup.provisioningUri.clear();
    state_.SetTwoFactorSetup(setup);
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnResumeTokenLine(const std::string&, const std::string& rest) {
    // Only for the session being established or running: a token still in
    // flight after /logout must not bring the session back.
    if (rest.empty() || rest.size() > 128 || !authVerified_.load()) return LineFlow::Continue;
    std::lock_guard<std::mutex> lock(reloginMutex_);
    resumeToken_ = rest;
    return LineFlow::Continue;
}

ChatClient::LineFlow ChatClient::OnTwoFactorChangedNotice(const std::string& line, const std::string&) {
    if (line.find("DESACTIVADA") != std::string::npos) {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        WipeString(resumeToken_);
    }
    state_.ClearLastError();
    state_.AddSystemLog(line);
    return LineFlow::Continue;
}
