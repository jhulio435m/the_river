// Per-connection read loop: framing, rate limits and routing of each command
// line to its handler (handlers/*.cpp).

#include <algorithm>
#include <chrono>
#include <ctime>
#include <thread>

#include "common/protocol/messages.h"
#include "common/protocol/wire.h"
#include "server/chat_server.h"
#include "src/server/server_internal.h"

using namespace river::protocol;
using namespace river::server_detail;

// Order is irrelevant (no prefix is a prefix of another); `access` decides
// in which connection state a command is accepted. Unknown lines are ignored.
const ChatServer::CommandRoute ChatServer::kCommandRoutes[] = {
    {kLegacyLoginInit, Access::Any, &ChatServer::OnLegacyLogin},
    {kLegacyLoginProof, Access::Any, &ChatServer::OnLegacyLogin},
    {kLegacyChange, Access::Any, &ChatServer::OnLegacyLogin},
    {kAuthStart, Access::PreAuth, &ChatServer::OnAuthStart},
    {kAuthProof, Access::PreAuth, &ChatServer::OnAuthProof},
    {kChange2, Access::FirstLogin, &ChatServer::OnChange2},
    {kKeySet, Access::Authenticated, &ChatServer::OnKeySet},
    {kKeyGet, Access::Authenticated, &ChatServer::OnKeyGet},
    {kMsg, Access::Authenticated, &ChatServer::OnRoomMessage},
    {kPm2, Access::Authenticated, &ChatServer::OnPm2},
    {kPmx, Access::Authenticated, &ChatServer::OnPmx},
    {kAttach2, Access::Authenticated, &ChatServer::OnAttachOffer},
    {kAuthTotp, Access::TwoFactor, &ChatServer::OnAuthTotp},
    {kTotpSetup, Access::Authenticated, &ChatServer::OnTotpSetup},
    {kTotpConfirm, Access::Authenticated, &ChatServer::OnTotpConfirm},
    {kTotpDisable, Access::Authenticated, &ChatServer::OnTotpDisable},
    {kLogout, Access::Authenticated, &ChatServer::OnLogout},
};

void ChatServer::HandleClient(SocketHandle clientSocket) {
    Connection conn;
    conn.socket = clientSocket;
    conn.rateWindowStart = time(nullptr);
    // This connection's own channel (registered by Run() before the thread),
    // so a shutdown racing with accept() still reaches this connection.
    conn.self = ChannelFor(clientSocket);

    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    SendLine(clientSocket, "SYSTEM: UPLINK ESTABLISHED. PROTO=2");

    while (true) {
        std::uint16_t frameType = 0;
        std::string raw;
        if (!RecvFrame(clientSocket, frameType, raw, 1024 * 1024)) break;
        if (ProcessFrame(conn, frameType, raw) == Flow::Close) break;
    }

    FinishConnection(conn);
    HandlerFinished();  // must stay last: Run() may tear down after this
}

void ChatServer::ResetRateWindowIfNeeded(Connection& conn) {
    const time_t now = time(nullptr);
    if (now - conn.rateWindowStart < 60) return;
    conn.rateWindowStart = now;
    conn.linesInWindow = 0;
    conn.messagesInWindow = 0;
    conn.attachmentsInWindow = 0;
    conn.attachmentChunksInWindow = 0;
    conn.framesInWindow = 0;
    conn.keyLookupsInWindow = 0;
    conn.keyLimitNoticeSent = false;
}

ChatServer::Flow ChatServer::CloseWith(Connection& conn, const std::string& notice) {
    SendLineThenClose(conn.socket, notice);
    return Flow::Close;
}

ChatServer::Flow ChatServer::ProcessFrame(Connection& conn, std::uint16_t frameType, std::string& raw) {
    ResetRateWindowIfNeeded(conn);
    // Every frame, of any type and in any state, counts here.
    if (++conn.framesInWindow > kMaxFramesPerMinute) return CloseWith(conn, "SYSTEM: LIMITE DE TRAFICO EXCEDIDO.");
    // Binary / unknown frames before authentication: protocol abuse.
    if (!conn.Proven() && frameType != kFrameTypeText) return CloseWith(conn, "SYSTEM: CREDENCIALES INCORRECTAS.");
    if (conn.authed) {
        std::lock_guard<std::mutex> lk(clientsMutex_);
        auto it = clients_.find(conn.socket);
        if (it != clients_.end()) it->second.lastSeen = time(nullptr);
    }
    if (frameType == kFrameTypeAttachmentChunk) return OnAttachmentChunk(conn, raw);
    if (frameType != kFrameTypeText) {
        // Unknown frame types count like a text line.
        if (++conn.linesInWindow > kMaxLinesPerMinute) return CloseWith(conn, "SYSTEM: LIMITE DE TRAFICO EXCEDIDO.");
        return Flow::Continue;
    }
    return ProcessTextLine(conn, raw);
}

ChatServer::Flow ChatServer::ProcessTextLine(Connection& conn, std::string& raw) {
    raw.erase(std::remove(raw.begin(), raw.end(), '\r'), raw.end());
    if (!conn.Proven() && ++conn.preAuthLines > kMaxPreAuthLines)
        return CloseWith(conn, "SYSTEM: LIMITE DE TRAFICO EXCEDIDO.");
    // [KEY_GET] has its own (per-name) budget once authenticated.
    const bool isKeyGet = conn.authed && StartsWith(raw, kKeyGet);
    if (!isKeyGet && ++conn.linesInWindow > kMaxLinesPerMinute)
        return CloseWith(conn, "SYSTEM: LIMITE DE TRAFICO EXCEDIDO.");
    if (raw.empty()) return Flow::Continue;
    if (raw.size() > kMaxLineBytes) {
        SendLine(conn.socket, "SYSTEM: LINEA DEMASIADO GRANDE.");
        return Flow::Continue;
    }
    if (raw == "PONG") return Flow::Continue;
    if (raw == "PING") {
        // Not answered before AUTH_OK (no free keep-alive pre-auth).
        if (conn.Proven()) SendLine(conn.socket, "PONG");
        return Flow::Continue;
    }
    return DispatchCommand(conn, raw);
}

ChatServer::Flow ChatServer::DispatchCommand(Connection& conn, const std::string& line) {
    for (const CommandRoute& route : kCommandRoutes) {
        if (!StartsWith(line, route.prefix)) continue;
        bool allowed = false;
        switch (route.access) {
            case Access::Any: allowed = true; break;
            case Access::PreAuth: allowed = !conn.Proven() && !conn.twoFactorPending; break;
            case Access::TwoFactor: allowed = conn.twoFactorPending; break;
            case Access::FirstLogin: allowed = conn.firstLoginPending && !conn.nick.empty(); break;
            case Access::Authenticated: allowed = conn.authed; break;
        }
        if (!allowed) return Flow::Continue;
        return (this->*route.handler)(conn, line.substr(std::char_traits<char>::length(route.prefix)));
    }
    return Flow::Continue;
}

void ChatServer::FinishConnection(Connection& conn) {
    bool replacedByNewerSession = false;
    {
        std::lock_guard<std::mutex> lk(clientsMutex_);
        clients_.erase(conn.socket);
        for (const auto& [sock, cl] : clients_) {
            if (cl.auth && cl.nick == conn.nick) {
                replacedByNewerSession = true;
                break;
            }
        }
    }
    UnregisterSocket(conn.socket);
    openConnections_.fetch_sub(1);
    if (!conn.nick.empty() && conn.authed && !replacedByNewerSession) {
        Broadcast(conn.nick + " salió");
        BroadcastUsers();
    }
}
