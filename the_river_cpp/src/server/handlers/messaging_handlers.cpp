// Room messages, end-to-end private envelopes (PM2/PMX) and public keys.

#include <ctime>

#include "common/e2e_crypto.h"
#include "common/protocol/messages.h"
#include "common/protocol/wire.h"
#include "common/security_utils.h"
#include "server/chat_server.h"
#include "src/server/server_internal.h"

using namespace river::protocol;
using namespace river::server_detail;

ChatServer::Flow ChatServer::OnKeySet(Connection& conn, const std::string& args) {
    std::string keyRaw;
    std::string keyB64;
    if (!DecodeB64Field(args, keyRaw, keyB64) || keyRaw.size() != river::e2e::kKeyBytes) {
        SendLine(conn.socket, "SYSTEM: CLAVE PUBLICA RECHAZADA.");
        return Flow::Continue;
    }
    const KeySetResult result = repo_.SetUserKey(conn.nick, keyB64);
    if (result == KeySetResult::Error) {
        SendLine(conn.socket, "SYSTEM: CLAVE PUBLICA RECHAZADA.");
        return Flow::Continue;
    }
    SendLine(conn.socket, "SYSTEM: CLAVE PUBLICA REGISTRADA.");
    if (result == KeySetResult::Changed) {
        LogRuntime("KEY", "Clave publica de '" + conn.nick + "' actualizada (" + river::e2e::Fingerprint(keyRaw) + ").");
        Broadcast("KEY_CHANGED:" + conn.nick);
    }
    return Flow::Continue;
}

ChatServer::Flow ChatServer::OnKeyGet(Connection& conn, const std::string& args) {
    // [KEY_GET]:<user>  or  [KEY_GET]:<u1>,<u2>,...  (max 50 names);
    // one KEY: line per name, in request order.
    for (const std::string& user : ParseKeyGetNames(args, kMaxKeyGetBatch)) {
        if (user.empty() || user.size() > 64 || HasControlOrSeparator(user)) continue;
        if (++conn.keyLookupsInWindow > kMaxKeyLookupsPerMinute) {
            if (!conn.keyLimitNoticeSent) {
                SendLine(conn.socket, "SYSTEM: LIMITE DE CONSULTAS DE CLAVES EXCEDIDO.");
                conn.keyLimitNoticeSent = true;
            }
            break;
        }
        std::string keyB64;
        if (IsValidUsername(user) && repo_.GetUserKey(user, keyB64))
            SendLine(conn.socket, "KEY:" + user + ":" + keyB64);
        else
            SendLine(conn.socket, "KEY:" + user + ":-");
    }
    return Flow::Continue;
}

ChatServer::Flow ChatServer::OnRoomMessage(Connection& conn, const std::string& args) {
    if (++conn.messagesInWindow > kMaxMessagesPerMinute) {
        SendLine(conn.socket, "SYSTEM: LIMITE DE MENSAJES EXCEDIDO.");
        return Flow::Continue;
    }
    std::string text;
    std::string textB64;
    if (!DecodeB64Field(args, text, textB64) || text.empty()) {
        SendLine(conn.socket, "SYSTEM: MENSAJE RECHAZADO.");
        return Flow::Continue;
    }
    if (text.size() > kMaxChatPayloadBytes) {
        SendLine(conn.socket, "SYSTEM: MENSAJE DEMASIADO GRANDE.");
        return Flow::Continue;
    }
    if (StartsWith(text, "/")) {
        if (conn.isAdmin) {
            ClientSession currentClient;
            {
                std::lock_guard<std::mutex> lk(clientsMutex_);
                currentClient = clients_[conn.socket];
            }
            HandleAdminCommand(conn.socket, currentClient, text);
        } else {
            // Never broadcast mistyped commands from regular users to the room.
            SendLine(conn.socket, "SYSTEM: Comando no disponible. Usa /help para ver los comandos.");
        }
        return Flow::Continue;
    }
    LogEncryptedMessage(conn.nick, textB64);
    std::lock_guard<std::mutex> delivery(deliveryMutex_);
    const long long ts = static_cast<long long>(time(nullptr));
    if (!repo_.AppendRoomMessage(conn.nick, ts, textB64))
        LogRuntime("DB", "No se pudo guardar un mensaje en room_history.");
    Broadcast("MSG:" + conn.nick + ":" + std::to_string(ts) + ":" + textB64);
    return Flow::Continue;
}

ChatServer::Flow ChatServer::OnPm2(Connection& conn, const std::string& args) {
    return OnPrivateMessage(conn, args, true);
}

ChatServer::Flow ChatServer::OnPmx(Connection& conn, const std::string& args) {
    return OnPrivateMessage(conn, args, false);
}

ChatServer::Flow ChatServer::OnPrivateMessage(Connection& conn, const std::string& args, bool queueIfOffline) {
    if (++conn.messagesInWindow > kMaxMessagesPerMinute) {
        SendLine(conn.socket, "SYSTEM: LIMITE DE MENSAJES EXCEDIDO.");
        return Flow::Continue;
    }
    PrivateEnvelope msg;
    std::string envelope;
    std::string envelopeB64;
    if (!ParsePrivateEnvelope(args, msg) || !IsValidUsername(msg.target) ||
        !DecodeB64Field(msg.envelopeB64, envelope, envelopeB64) || envelope.size() < river::e2e::kEnvelopeOverhead ||
        envelope.size() > kMaxPrivateEnvelopeBytes) {
        SendLine(conn.socket, "SYSTEM: MENSAJE PRIVADO RECHAZADO.");
        return Flow::Continue;
    }
    RoutePrivateEnvelope(conn.socket, conn.nick, msg.target, envelopeB64, queueIfOffline);
    return Flow::Continue;
}

void ChatServer::RoutePrivateEnvelope(SocketHandle senderSocket,
                                      const std::string& fromNick,
                                      const std::string& toNick,
                                      const std::string& envelopeB64,
                                      bool queueIfOffline) {
    const long long ts = static_cast<long long>(time(nullptr));
    const std::string line = std::string(queueIfOffline ? "PM2:" : "PMX:") + fromNick + ":" +
                             std::to_string(ts) + ":" + envelopeB64;
    std::lock_guard<std::mutex> delivery(deliveryMutex_);
    if (SendDirectLineToUser(toNick, line)) return;
    if (!repo_.UserExists(toNick)) {
        SendLine(senderSocket, "SYSTEM: Usuario '" + toNick + "' no encontrado.");
        return;
    }
    if (!queueIfOffline) {
        SendLine(senderSocket, "SYSTEM: Usuario '" + toNick + "' no conectado.");
        return;
    }
    switch (repo_.QueueOfflinePm(toNick, fromNick, ts, envelopeB64)) {
        case OfflineQueueResult::Queued:
            SendLine(senderSocket, "SYSTEM: Mensaje privado en cola para " + toNick + ".");
            break;
        case OfflineQueueResult::Full:
        case OfflineQueueResult::SenderQuota:
            SendLine(senderSocket, "SYSTEM: Cola de mensajes privados llena para " + toNick + ".");
            break;
        case OfflineQueueResult::Error:
            SendLine(senderSocket, "SYSTEM: MENSAJE PRIVADO RECHAZADO.");
            break;
    }
}

