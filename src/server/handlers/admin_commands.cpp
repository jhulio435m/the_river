// Admin commands: sent by an admin session as a room [MSG] starting with '/'.
// Each command is one function; kAdminRoutes maps the name to it.

#include <ctime>
#include <string>
#include <vector>

#include "common/base64.h"
#include "common/device_key.h"
#include "common/totp.h"
#include "common/e2e_crypto.h"
#include "common/protocol/wire.h"
#include "common/security_utils.h"
#include "common/shared_config.h"
#include "server/chat_server.h"
#include "src/server/server_internal.h"

using namespace river::protocol;
using namespace river::server_detail;

// {name, required arguments after the name, usage line sent when missing, handler}
const ChatServer::AdminRoute ChatServer::kAdminRoutes[] = {
    {"/help", 0, "", &ChatServer::AdminHelp},
    {"/whois", 1, "SYSTEM: Uso: /whois <user>", &ChatServer::AdminWhois},
    {"/accounts", 0, "", &ChatServer::AdminAccounts},
    {"/bans", 0, "", &ChatServer::AdminBans},
    {"/banuser", 1, "SYSTEM: Uso: /banuser <user> [razon]", &ChatServer::AdminBanUser},
    {"/resethwid", 1, "SYSTEM: Uso: /resethwid <user>", &ChatServer::AdminResetHwid},
    {"/deluser", 1, "SYSTEM: Uso: /deluser <user>", &ChatServer::AdminDelUser},
    {"/announce", 1, "SYSTEM: Uso: /announce <texto>", &ChatServer::AdminAnnounce},
    {"/newuser", 0, "", &ChatServer::AdminNewUser},
    {"/passwd", 2, "SYSTEM: Uso: /passwd <user> <new-key>", &ChatServer::AdminPasswd},
    {"/banhwid", 1, "SYSTEM: Uso: /banhwid <hwid> [razon]", &ChatServer::AdminBanHwid},
    {"/unbanhwid", 1, "SYSTEM: Uso: /unbanhwid <hwid>", &ChatServer::AdminUnbanHwid},
    {"/users", 0, "", &ChatServer::AdminUsers},
    {"/kick", 1, "SYSTEM: Uso: /kick <user> [razon]", &ChatServer::AdminKick},
    {"/reset2fa", 1, "SYSTEM: Uso: /reset2fa <user>", &ChatServer::AdminReset2fa},
    {"/newdevice", 1, "SYSTEM: Uso: /newdevice <user>", &ChatServer::AdminNewDevice},
    {"/devices", 1, "SYSTEM: Uso: /devices <user>", &ChatServer::AdminDevices},
    {"/revokedevice", 2, "SYSTEM: Uso: /revokedevice <user> <huella>", &ChatServer::AdminRevokeDevice},
};

void ChatServer::HandleAdminCommand(SocketHandle clientSocket,
                                    const ClientSession& currentClient,
                                    const std::string& command) {
    const std::vector<std::string> parts = SplitWhitespace(command);
    if (parts.empty()) return;
    for (const AdminRoute& route : kAdminRoutes) {
        if (parts[0] != route.name) continue;
        // Admin accounts must have 2FA before using any command but /help
        // (THE_RIVER_ADMIN_2FA=optional turns this off, e.g. to recover).
        if (route.handler != &ChatServer::AdminHelp && AdminMustEnableTwoFactor(currentClient.nick)) {
            SendLine(clientSocket, "SYSTEM: Activa 2FA antes de usar comandos de admin: /2fa on");
            return;
        }
        if (parts.size() < 1 + route.minArgs) {
            SendLine(clientSocket, route.usage);
            return;
        }
        (this->*route.handler)(AdminContext{clientSocket, currentClient, parts, command});
        return;
    }
    SendLine(clientSocket, "SYSTEM: Comando admin no reconocido. Usa /help.");
}

void ChatServer::AdminHelp(const AdminContext& ctx) {
    SendLine(
        ctx.socket,
        "SYSTEM: /newuser | /passwd <user> <new-key> | /banhwid <hwid> [reason] | "
        "/unbanhwid <hwid> | /banuser <user> [reason] | /bans | /users | /accounts | "
        "/whois <user> | /kick <user> [reason] | /resethwid <user> | /deluser <user> | "
        "/announce <text> | /reset2fa <user> | /newdevice <user> | /devices <user> | /revokedevice <user> <fp>");
}

void ChatServer::AdminWhois(const AdminContext& ctx) {
    std::string fingerprint = "-";
    {
        std::string keyB64;
        std::string keyRaw;
        if (repo_.GetUserKey(ctx.parts[1], keyB64) && river::base64::DecodeToString(keyB64, keyRaw)) {
            const std::string fp = river::e2e::Fingerprint(keyRaw);
            if (!fp.empty()) fingerprint = fp;
        }
    }
    ClientSession target;
    if (DescribeUser(ctx.parts[1], target)) {
        const time_t now = time(nullptr);
        SendLine(ctx.socket,
                 "SYSTEM: WHOIS " + target.nick +
                     " | conectado | admin=" + (target.isAdmin ? "si" : "no") +
                     " | hwid=" + (target.hwid.empty() ? "-" : target.hwid) +
                     " | sesion=" + FormatDuration(now - target.connectedAt) +
                     " | ultima actividad hace " + FormatDuration(now - target.lastSeen) +
                     " | huella=" + fingerprint + " | equipos=" + std::to_string(repo_.CountDevices(ctx.parts[1])) +
                     " | 2fa=" + (repo_.HasTotp(ctx.parts[1]) ? "si" : "no"));
        return;
    }
    UserRecord record = repo_.FindUserByUsername(ctx.parts[1]);
    if (!record.found) {
        SendLine(ctx.socket, "SYSTEM: Usuario '" + ctx.parts[1] + "' no existe.");
        return;
    }
    SendLine(ctx.socket,
             "SYSTEM: WHOIS " + ctx.parts[1] +
                 " | desconectado | admin=" + (record.isAdmin ? "si" : "no") +
                 " | primer_acceso=" + (record.firstLogin ? "pendiente" : "completado") +
                 " | hwid=" + (record.hwid.empty() ? "-" : record.hwid) +
                 " | huella=" + fingerprint + " | equipos=" + std::to_string(repo_.CountDevices(ctx.parts[1])) +
                     " | 2fa=" + (repo_.HasTotp(ctx.parts[1]) ? "si" : "no"));
}

void ChatServer::AdminAccounts(const AdminContext& ctx) {
    const std::vector<UserSummary> users = repo_.ListUsers();
    std::string line = "SYSTEM: Cuentas registradas (" + std::to_string(users.size()) + "): ";
    bool first = true;
    for (const auto& user : users) {
        if (!first) line += ", ";
        line += user.username;
        if (user.isAdmin) line += " [admin]";
        if (user.firstLoginPending) line += " [pendiente]";
        if (!user.hwidBound && !user.isAdmin) line += " [sin hwid]";
        first = false;
    }
    SendLine(ctx.socket, line);
}

void ChatServer::AdminBans(const AdminContext& ctx) {
    const std::vector<BannedHwidRecord> bans = repo_.ListBannedHwids();
    if (bans.empty()) {
        SendLine(ctx.socket, "SYSTEM: No hay HWIDs baneados.");
        return;
    }
    SendLine(ctx.socket, "SYSTEM: HWIDs baneados (" + std::to_string(bans.size()) + "):");
    for (const auto& ban : bans) {
        SendLine(ctx.socket,
                 "SYSTEM:   " + ban.hwid + " | " + FormatTimestamp(static_cast<time_t>(ban.bannedAt)) +
                     " | " + (ban.reason.empty() ? "-" : ban.reason));
    }
}

void ChatServer::AdminBanUser(const AdminContext& ctx) {
    if (ctx.parts[1] == river::AdminUsername()) {
        SendLine(ctx.socket, "SYSTEM: No se puede banear al admin.");
        return;
    }
    std::string hwid;
    ClientSession target;
    if (DescribeUser(ctx.parts[1], target)) {
        if (target.isAdmin) {
            SendLine(ctx.socket, "SYSTEM: No se puede banear a un admin.");
            return;
        }
        hwid = target.hwid;
    } else {
        UserRecord record = repo_.FindUserByUsername(ctx.parts[1]);
        if (!record.found) {
            SendLine(ctx.socket, "SYSTEM: Usuario '" + ctx.parts[1] + "' no existe.");
            return;
        }
        if (record.isAdmin) {
            SendLine(ctx.socket, "SYSTEM: No se puede banear a un admin.");
            return;
        }
        hwid = record.hwid;
    }
    if (hwid.empty()) {
        SendLine(ctx.socket, "SYSTEM: El usuario '" + ctx.parts[1] + "' no tiene HWID asociado todavia.");
        return;
    }
    std::string reason = RestAfterToken(ctx.command, 2);
    if (reason.empty()) reason = "ban administrativo de " + ctx.parts[1];
    if (repo_.BanHwid(hwid, reason)) {
        AuditAdminAction(ctx.admin.nick, "banuser", ctx.parts[1] + " " + hwid + " " + reason);
        DisconnectByHwid(hwid, "HWID baneado.");
        SendLine(ctx.socket, "SYSTEM: Usuario " + ctx.parts[1] + " baneado (HWID " + hwid + ").");
    } else {
        SendLine(ctx.socket, "SYSTEM: No se pudo banear al usuario.");
    }
}

void ChatServer::AdminResetHwid(const AdminContext& ctx) {
    if (repo_.ResetUserHwid(ctx.parts[1])) {
        AuditAdminAction(ctx.admin.nick, "resethwid", ctx.parts[1]);
        SendLine(ctx.socket, "SYSTEM: HWID liberado para " + ctx.parts[1] + ". Se asociara en su proximo acceso.");
    } else {
        SendLine(ctx.socket, "SYSTEM: No se pudo liberar el HWID de " + ctx.parts[1] + ".");
    }
}

void ChatServer::AdminDelUser(const AdminContext& ctx) {
    if (ctx.parts[1] == river::AdminUsername() || ctx.parts[1] == ctx.admin.nick) {
        SendLine(ctx.socket, "SYSTEM: No se puede eliminar esa cuenta.");
        return;
    }
    if (repo_.DeleteUser(ctx.parts[1])) {
        AuditAdminAction(ctx.admin.nick, "deluser", ctx.parts[1]);
        if (KickUser(ctx.parts[1], "Cuenta eliminada por admin.")) BroadcastUsers();
        SendLine(ctx.socket, "SYSTEM: Cuenta eliminada: " + ctx.parts[1]);
    } else {
        SendLine(ctx.socket, "SYSTEM: No se pudo eliminar la cuenta " + ctx.parts[1] + ".");
    }
}

void ChatServer::AdminAnnounce(const AdminContext& ctx) {
    const std::string text = RestAfterToken(ctx.command, 1);
    AuditAdminAction(ctx.admin.nick, "announce", text);
    Broadcast("SYSTEM: [ANUNCIO] " + text);
}

void ChatServer::AdminNewUser(const AdminContext& ctx) {
    std::string username;
    std::string initialPassword;
    if (repo_.CreateNextUser(username, initialPassword)) {
        // The one-time password goes only to this admin connection; it is
        // never logged or audited.
        AuditAdminAction(ctx.admin.nick, "newuser", username);
        if (initialPassword.empty()) {
            SendLine(ctx.socket, "SYSTEM: NUEVO USUARIO: " + username +
                                       " / clave inicial definida por THE_RIVER_NEW_USER_PASSWORD");
        } else {
            SendLine(ctx.socket, "SYSTEM: NUEVO USUARIO: " + username + " / clave inicial: " +
                                       initialPassword +
                                       " (de un solo uso; entregala por un canal seguro, no se vuelve a mostrar)");
        }
    } else {
        SendLine(ctx.socket, "SYSTEM: ERROR creando usuario.");
    }
}

void ChatServer::AdminPasswd(const AdminContext& ctx) {
    // The new password may contain spaces: take the rest of the line.
    const std::string newPassword = RestAfterToken(ctx.command, 2);
    if (!IsValidUsername(ctx.parts[1]) || !IsStrongEnoughPassword(newPassword)) {
        SendLine(ctx.socket, "SYSTEM: Usuario o clave no cumple la politica de seguridad.");
        return;
    }
    if (repo_.ResetUserPassword(ctx.parts[1], newPassword)) {
        AuditAdminAction(ctx.admin.nick, "passwd", ctx.parts[1]);
        SendLine(ctx.socket, "SYSTEM: Clave actualizada para " + ctx.parts[1]);
    } else {
        SendLine(ctx.socket, "SYSTEM: No se pudo actualizar la clave de " + ctx.parts[1]);
    }
}

void ChatServer::AdminBanHwid(const AdminContext& ctx) {
    std::string reason = RestAfterToken(ctx.command, 2);
    if (reason.empty()) reason = "ban administrativo";
    if (repo_.BanHwid(ctx.parts[1], reason)) {
        AuditAdminAction(ctx.admin.nick, "banhwid", ctx.parts[1] + " " + reason);
        DisconnectByHwid(ctx.parts[1], "HWID baneado.");
        SendLine(ctx.socket, "SYSTEM: HWID baneado: " + ctx.parts[1]);
    } else {
        SendLine(ctx.socket, "SYSTEM: No se pudo banear HWID.");
    }
}

void ChatServer::AdminUnbanHwid(const AdminContext& ctx) {
    if (repo_.UnbanHwid(ctx.parts[1])) {
        AuditAdminAction(ctx.admin.nick, "unbanhwid", ctx.parts[1]);
        SendLine(ctx.socket, "SYSTEM: HWID desbloqueado: " + ctx.parts[1]);
    } else {
        SendLine(ctx.socket, "SYSTEM: No se pudo desbloquear HWID.");
    }
}

void ChatServer::AdminUsers(const AdminContext& ctx) {
    SendLine(ctx.socket, "SYSTEM: Usuarios activos: " + BuildUsersSnapshot());
}

void ChatServer::AdminKick(const AdminContext& ctx) {
    if (ctx.parts[1] == river::AdminUsername()) {
        SendLine(ctx.socket, "SYSTEM: No se puede expulsar al admin.");
        return;
    }
    std::string kickReason = RestAfterToken(ctx.command, 2);
    if (kickReason.empty()) kickReason = "Expulsado por admin.";
    if (KickUser(ctx.parts[1], kickReason)) {
        AuditAdminAction(ctx.admin.nick, "kick", ctx.parts[1]);
        Broadcast("SYSTEM: [ADMIN] NODE " + ctx.parts[1] + " KICKED.");
        BroadcastUsers();
    } else {
        SendLine(ctx.socket, "SYSTEM: Usuario no encontrado.");
    }
}

void ChatServer::AdminReset2fa(const AdminContext& ctx) {
    // For users who lost their authenticator and backup codes. The account
    // can log in with its password alone afterwards (and re-enable 2FA).
    if (repo_.DisableTotp(ctx.parts[1])) {
        AuditAdminAction(ctx.admin.nick, "reset2fa", ctx.parts[1]);
        SendLine(ctx.socket, "SYSTEM: 2FA desactivada para " + ctx.parts[1] + ".");
    } else {
        SendLine(ctx.socket, "SYSTEM: " + ctx.parts[1] + " no tiene 2FA activa.");
    }
}

void ChatServer::AdminNewDevice(const AdminContext& ctx) {
    // One-time code that lets <user> enroll one more device (7 days). It goes
    // only to this admin connection and is never logged.
    if (!repo_.UserExists(ctx.parts[1])) {
        SendLine(ctx.socket, "SYSTEM: Usuario '" + ctx.parts[1] + "' no existe.");
        return;
    }
    const std::string code = river::totp::NewBackupCode();
    if (code.empty() || !repo_.IssueEnrollment(ctx.parts[1], river::totp::NormalizeBackupCode(code))) {
        SendLine(ctx.socket, "SYSTEM: No se pudo crear el codigo de alta.");
        return;
    }
    AuditAdminAction(ctx.admin.nick, "newdevice", ctx.parts[1]);
    SendLine(ctx.socket, "SYSTEM: CODIGO DE ALTA para " + ctx.parts[1] + ": " + code +
                             " (un solo uso, valido 7 dias; entregalo por un canal seguro)");
}

void ChatServer::AdminDevices(const AdminContext& ctx) {
    const std::vector<DeviceRecord> devices = repo_.ListDevices(ctx.parts[1]);
    if (devices.empty()) {
        SendLine(ctx.socket, "SYSTEM: " + ctx.parts[1] + " no tiene equipos registrados.");
        return;
    }
    SendLine(ctx.socket, "SYSTEM: Equipos de " + ctx.parts[1] + " (" + std::to_string(devices.size()) + "):");
    for (const DeviceRecord& d : devices) {
        std::string raw;
        river::base64::DecodeToString(d.pubKeyB64, raw);
        SendLine(ctx.socket, "SYSTEM:   " + river::device::Fingerprint(raw) +
                                 " | alta " + FormatTimestamp(static_cast<time_t>(d.addedAt)) +
                                 " | ultimo uso " + FormatTimestamp(static_cast<time_t>(d.lastSeen)));
    }
}

void ChatServer::AdminRevokeDevice(const AdminContext& ctx) {
    for (const DeviceRecord& d : repo_.ListDevices(ctx.parts[1])) {
        std::string raw;
        river::base64::DecodeToString(d.pubKeyB64, raw);
        if (river::device::Fingerprint(raw) != ctx.parts[2]) continue;
        if (!repo_.RemoveDevice(ctx.parts[1], d.pubKeyB64)) break;
        AuditAdminAction(ctx.admin.nick, "revokedevice", ctx.parts[1] + " " + ctx.parts[2]);
        // Its sessions end now; the other devices simply log in again.
        if (KickUser(ctx.parts[1], "Equipo revocado por admin.")) BroadcastUsers();
        SendLine(ctx.socket, "SYSTEM: Equipo " + ctx.parts[2] + " revocado para " + ctx.parts[1] + ".");
        return;
    }
    SendLine(ctx.socket, "SYSTEM: " + ctx.parts[1] + " no tiene un equipo con huella " + ctx.parts[2] + ".");
}
