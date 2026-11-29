#include "server/chat_server.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <cstdio>
#include <cstdint>
#include <exception>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <signal.h>
#include <sys/select.h>
#endif

#include "common/base64.h"
#include "common/e2e_crypto.h"
#include "common/protocol/messages.h"
#include "common/protocol/wire.h"
#include "common/scram.h"
#include "common/secure_envelope.h"
#include "common/security_utils.h"
#include "common/shared_config.h"
#include "src/server/server_internal.h"

using namespace river::protocol;
using namespace river::server_detail;

namespace {

std::atomic<bool> g_stopRequested{false};

long long SteadyNowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

void ShutdownRaw(SocketHandle sock) {
#ifdef _WIN32
    shutdown(sock, SD_BOTH);
#else
    shutdown(sock, SHUT_RDWR);
#endif
}

#ifdef _WIN32
BOOL WINAPI ConsoleCtrlHandler(DWORD type) {
    switch (type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
        case CTRL_SHUTDOWN_EVENT:
            ChatServer::RequestStop();
            return TRUE;
        default:
            return FALSE;
    }
}
#else
extern "C" void HandleStopSignal(int) {
    ChatServer::RequestStop();
}
#endif

void InstallStopHandlers() {
#ifdef _WIN32
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);
#else
    struct sigaction sa {};
    sa.sa_handler = HandleStopSignal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;  // no SA_RESTART: let select() return EINTR promptly
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);
#endif
}

void ApplySocketTimeouts(SocketHandle sock) {
#ifdef _WIN32
    DWORD recvTimeout = kSocketRecvTimeoutSeconds * 1000;
    DWORD sendTimeout = kSocketSendTimeoutSeconds * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&recvTimeout), sizeof(recvTimeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sendTimeout), sizeof(sendTimeout));
#else
    timeval recvTimeout{};
    recvTimeout.tv_sec = kSocketRecvTimeoutSeconds;
    timeval sendTimeout{};
    sendTimeout.tv_sec = kSocketSendTimeoutSeconds;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &recvTimeout, sizeof(recvTimeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout, sizeof(sendTimeout));
#endif
}

std::string JsonEscape(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 8);
    for (unsigned char c : value) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7] = {};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

}

ChatServer::ChatServer(const std::string& dbPath, const std::string& logPath)
    : dbPath_(dbPath), logPath_(logPath),
      fakeSaltSecret_(river::scram::RandomNonceHex(32)) {
    if (fakeSaltSecret_.empty()) fakeSaltSecret_ = RandomHex(32);
}

std::string ChatServer::FakeSaltHex(const std::string& username) const {
    // 16 bytes, like a real salt; stable for the process lifetime so repeated
    // AUTH_START for the same unknown name does not reveal it is fake.
    return ToLowerAscii(HmacSha256Hex(fakeSaltSecret_, "river-fake-salt|" + username)).substr(0, 32);
}

void ChatServer::SetClockForTesting(std::function<long long()> clock) {
    clock_ = clock;
    repo_.SetClock(std::move(clock));
}

long long ChatServer::NowUnix() const {
    return clock_ ? clock_() : static_cast<long long>(time(nullptr));
}

void ChatServer::RequestStop() {
    g_stopRequested.store(true);
}

void ChatServer::RegisterSocket(SocketHandle sock) {
    auto channel = std::make_shared<SocketChannel>();
    channel->sock = sock;
    channel->phase.store(kPhasePreAuth);
    channel->phaseSinceMs.store(SteadyNowMs());
    channel->writer = std::thread(&ChatServer::WriterLoop, this, channel);
    std::lock_guard<std::mutex> lk(channelsMutex_);
    channels_[sock] = channel;
}

void ChatServer::WriterLoop(std::shared_ptr<SocketChannel> channel) {
    bool sendFailed = false;
    std::unique_lock<std::mutex> lk(channel->mutex);
    while (true) {
        channel->cv.wait(lk, [&] {
            return channel->closed || channel->draining || !channel->queue.empty();
        });
        if (channel->closed) break;
        if (channel->queue.empty()) break;  // draining and nothing left to flush

        OutboundFrame frame = std::move(channel->queue.front());
        channel->queue.pop_front();
        channel->queuedBytes -= frame.payload.size();
        if (frame.closeAfter) {
            // Everything queued before the sentinel has been written.
            ShutdownChannelLocked(*channel);
            break;
        }

        lk.unlock();
        // The descriptor stays open while this thread runs: UnregisterSocket
        // joins us before closing it.
        const bool ok = ::SendFrame(channel->sock, frame.type, frame.payload);
        lk.lock();
        if (!ok) {
            sendFailed = !channel->closed;
            ShutdownChannelLocked(*channel);
            break;
        }
    }
    channel->accepting = false;
    channel->queue.clear();
    channel->queuedBytes = 0;
    channel->writerDone = true;
    const SocketHandle sock = channel->sock;
    lk.unlock();
    channel->cv.notify_all();
    if (sendFailed) LogRuntime("NET", "send failed on socket " + std::to_string(sock));
}

void ChatServer::UnregisterSocket(SocketHandle sock) {
    std::shared_ptr<SocketChannel> channel;
    {
        std::lock_guard<std::mutex> lk(channelsMutex_);
        auto it = channels_.find(sock);
        if (it != channels_.end()) {
            channel = it->second;
            channels_.erase(it);
        }
    }
    if (!channel) {
        CloseSocketHandle(sock);
        return;
    }
    {
        std::unique_lock<std::mutex> lk(channel->mutex);
        // Let the writer flush what is already queued (e.g. a final rate-limit
        // notice), but never wait unboundedly on a slow peer.
        channel->accepting = false;
        channel->draining = true;
        channel->cv.notify_all();
        if (!channel->cv.wait_for(lk, std::chrono::milliseconds(kUnregisterDrainMillis),
                                  [&] { return channel->writerDone; })) {
            ShutdownRaw(sock);  // unblocks a writer stuck in send()
        }
        // From here on nobody but this thread touches the descriptor:
        // ShutdownSocket/Enqueue check `closed` under this mutex.
        channel->closed = true;
    }
    channel->cv.notify_all();
    if (channel->writer.joinable()) channel->writer.join();
    CloseSocketHandle(sock);
}

std::shared_ptr<ChatServer::SocketChannel> ChatServer::ChannelFor(SocketHandle sock) {
    std::lock_guard<std::mutex> lk(channelsMutex_);
    auto it = channels_.find(sock);
    return it == channels_.end() ? nullptr : it->second;
}

void ChatServer::ShutdownChannelLocked(SocketChannel& channel) {
    channel.accepting = false;
    channel.queue.clear();
    channel.queuedBytes = 0;
    // Only shut the stream down; the owning handler thread performs the close.
    if (!channel.closed) ShutdownRaw(channel.sock);
    channel.cv.notify_all();
}

void ChatServer::ShutdownSocket(SocketHandle sock) {
    ShutdownChannel(ChannelFor(sock));
}

// Acts on the channel object, never on a bare descriptor: once a connection
// is gone its channel is `closed`, so a reused descriptor is never touched.
void ChatServer::ShutdownChannel(const std::shared_ptr<SocketChannel>& channel) {
    if (!channel) return;
    std::lock_guard<std::mutex> guard(channel->mutex);
    if (channel->closed) return;
    ShutdownChannelLocked(*channel);
}

void ChatServer::SetPhase(const std::shared_ptr<SocketChannel>& channel, int phase) {
    if (!channel) return;
    channel->phaseSinceMs.store(SteadyNowMs());
    channel->phase.store(phase);
}

bool ChatServer::AdmitNewConnection() {
    std::shared_ptr<SocketChannel> victim;
    {
        std::lock_guard<std::mutex> lk(channelsMutex_);
        int total = 0;
        int preAuth = 0;
        for (auto& [sock, channel] : channels_) {
            if (channel->evicted.load()) continue;
            ++total;
            if (channel->phase.load() != kPhasePreAuth) continue;
            ++preAuth;
            if (!victim || channel->phaseSinceMs.load() < victim->phaseSinceMs.load()) victim = channel;
        }
        const bool full = total >= kMaxConcurrentConnections || preAuth >= kMaxUnauthenticatedConnections;
        if (!full) return true;
        // Every slot is held by authenticated / first-login connections.
        if (!victim) return false;
        victim->evicted.store(true);
    }
    // No notice: an attacker that does not read would hold the writer.
    ShutdownChannel(victim);
    // Only the accept thread gets here; log at most once per 10 s under a flood.
    static long long lastLogMs = 0;
    static int suppressed = 0;
    const long long nowMs = SteadyNowMs();
    if (nowMs - lastLogMs >= 10000) {
        LogRuntime("NET", "Cupo de conexiones sin autenticar lleno; se descarta la mas antigua (" +
                              std::to_string(suppressed + 1) + " desde el ultimo aviso).");
        lastLogMs = nowMs;
        suppressed = 0;
    } else {
        ++suppressed;
    }
    return true;
}

void ChatServer::EnforceConnectionDeadlines() {
    std::vector<std::shared_ptr<SocketChannel>> expired;
    const long long now = SteadyNowMs();
    {
        std::lock_guard<std::mutex> lk(channelsMutex_);
        for (auto& [sock, channel] : channels_) {
            if (channel->evicted.load()) continue;
            const int phase = channel->phase.load();
            const long long age = now - channel->phaseSinceMs.load();
            if ((phase == kPhasePreAuth && age > kPreAuthDeadlineSeconds * 1000LL) ||
                (phase == kPhaseFirstLogin && age > kFirstLoginDeadlineSeconds * 1000LL) ||
                (phase == kPhaseTwoFactor && age > kTwoFactorDeadlineSeconds * 1000LL)) {
                channel->evicted.store(true);
                expired.push_back(channel);
            }
        }
    }
    for (auto& channel : expired) {
        // The notice goes first; ShutdownChannel below cuts a peer that does
        // not read (EnqueueFinal alone could wait on SO_SNDTIMEO).
        EnqueueFinal(channel, "SYSTEM: TIEMPO DE AUTENTICACION AGOTADO.");
    }
    if (!expired.empty()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        for (auto& channel : expired) ShutdownChannel(channel);
        LogRuntime("SEC", std::to_string(expired.size()) +
                              " conexion(es) cerradas por no autenticarse a tiempo.");
    }
}

bool ChatServer::Enqueue(const std::shared_ptr<SocketChannel>& channel, OutboundFrame frame) {
    if (!channel) return false;
    std::size_t bytes = 0;
    std::size_t frames = 0;
    {
        std::lock_guard<std::mutex> guard(channel->mutex);
        if (channel->closed || !channel->accepting) return false;
        const std::size_t size = frame.payload.size();
        if (channel->queue.size() >= kMaxQueuedFrames ||
            channel->queuedBytes + size > kMaxQueuedBytes) {
            // Never block the producer: drop the slow client instead.
            channel->overloaded = true;
            bytes = channel->queuedBytes;
            frames = channel->queue.size();
            ShutdownChannelLocked(*channel);
        } else {
            channel->queuedBytes += size;
            channel->queue.push_back(std::move(frame));
            channel->cv.notify_all();
            return true;
        }
    }
    LogRuntime("NET", "Cliente en socket " + std::to_string(channel->sock) +
                          " saturado (" + std::to_string(frames) + " frames, " +
                          std::to_string(bytes) + " bytes en cola); desconectando.");
    return false;
}

void ChatServer::EnqueueFinal(const std::shared_ptr<SocketChannel>& channel, const std::string& msg) {
    if (!channel) return;
    std::lock_guard<std::mutex> guard(channel->mutex);
    // Already closing (overloaded, earlier final notice, or handler exiting).
    if (channel->closed || !channel->accepting) return;
    // The notice bypasses the queue limits: it is small and the last frame.
    OutboundFrame notice;
    notice.type = kFrameTypeText;
    notice.payload = msg;
    channel->queuedBytes += notice.payload.size();
    channel->queue.push_back(std::move(notice));
    OutboundFrame sentinel;
    sentinel.closeAfter = true;
    channel->queue.push_back(std::move(sentinel));
    channel->accepting = false;
    channel->cv.notify_all();
}

void ChatServer::SendLineThenClose(SocketHandle sock, const std::string& msg) {
    EnqueueFinal(ChannelFor(sock), msg);
}

bool ChatServer::SendFrameLocked(SocketHandle sock, std::uint16_t type, const std::string& payload) {
    OutboundFrame frame;
    frame.type = type;
    frame.payload = payload;
    return Enqueue(ChannelFor(sock), std::move(frame));
}

bool ChatServer::SendLine(SocketHandle sock, const std::string& msg) {
    return SendFrameLocked(sock, kFrameTypeText, msg);
}

void ChatServer::ShutdownAllClients(const std::string& notice) {
    std::vector<std::shared_ptr<SocketChannel>> snapshot;
    {
        std::lock_guard<std::mutex> lk(channelsMutex_);
        for (auto& [sock, channel] : channels_) snapshot.push_back(channel);
    }
    for (auto& channel : snapshot) EnqueueFinal(channel, notice);
}

void ChatServer::HandlerFinished() {
    std::lock_guard<std::mutex> lk(handlersMutex_);
    --activeHandlers_;
    handlersCv_.notify_all();
}

void ChatServer::RegisterAuthenticatedSession(const ClientSession& session) {
    std::vector<std::shared_ptr<SocketChannel>> replaced;
    {
        std::lock_guard<std::mutex> lk(clientsMutex_);
        for (auto& [sock, cl] : clients_) {
            if (sock != session.socket && cl.auth && cl.nick == session.nick) {
                cl.auth = false;
                if (auto channel = ChannelFor(sock)) replaced.push_back(channel);
            }
        }
        clients_[session.socket] = session;
    }
    for (auto& channel : replaced) {
        LogRuntime("SEC", "Sesion previa de '" + session.nick + "' reemplazada por un nuevo inicio de sesion.");
        EnqueueFinal(channel, "SYSTEM: SESION REEMPLAZADA. Tu identidad inicio sesion desde otra conexion.");
    }
}

void ChatServer::LogEncryptedMessage(const std::string& user, const std::string& encryptedPayload) {
    std::lock_guard<std::mutex> lk(logMutex_);
    std::ofstream f(logPath_, std::ios::app);
    if (!f.is_open()) return;

    char ts[32];
    std::time_t now = std::time(nullptr);
    std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", std::localtime(&now));
    std::string entry = std::string(ts) + "|" + user + ":payload_sha256=" + HashPassword(encryptedPayload);
    f << river::SealPayload(entry) << "\n";
}

void ChatServer::LogRuntime(const std::string& category, const std::string& message) {
    std::lock_guard<std::mutex> lk(logMutex_);
    char ts[32];
    std::time_t now = std::time(nullptr);
    std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", std::localtime(&now));
    
    std::string entry = "[" + category + "] " + message;
    std::cout << entry << std::endl;

    std::ofstream f("server_runtime.log", std::ios::app);
    if (f.is_open()) {
        f << ts << " " << entry << "\n";
    }
    std::ofstream jf("server_runtime.jsonl", std::ios::app);
    if (jf.is_open()) {
        jf << "{\"ts\":\"" << ts
           << "\",\"category\":\"" << JsonEscape(category)
           << "\",\"message\":\"" << JsonEscape(message) << "\"}\n";
    }
}

void ChatServer::Broadcast(const std::string& msg) {
    std::lock_guard<std::mutex> lk(clientsMutex_);
    for (auto& [sock, cl] : clients_)
        if (cl.auth) SendLine(sock, msg);
}

void ChatServer::BroadcastUsers() {
    std::lock_guard<std::mutex> lk(clientsMutex_);
    std::string list = "[USERS]:";
    for (auto& [sock, cl] : clients_)
        if (cl.auth) list += cl.nick + ",";
    for (auto& [sock, cl] : clients_)
        if (cl.auth) SendLine(sock, list);
}

bool ChatServer::SendDirectLineToUser(const std::string& toNick, const std::string& line) {
    std::lock_guard<std::mutex> lk(clientsMutex_);
    for (auto& [sock, cl] : clients_) {
        if (cl.auth && cl.nick == toNick) {
            SendLine(sock, line);
            return true;
        }
    }
    return false;
}

void ChatServer::AuditAdminAction(const std::string& admin, const std::string& action, const std::string& detail) {
    std::lock_guard<std::mutex> lk(logMutex_);
    std::ofstream f("admin_audit.log", std::ios::app);
    if (!f.is_open()) return;
    char ts[32];
    std::time_t now = std::time(nullptr);
    std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", std::localtime(&now));
    f << ts << "|" << admin << "|" << action << "|" << detail << "\n";
    std::ofstream jf("admin_audit.jsonl", std::ios::app);
    if (jf.is_open()) {
        jf << "{\"ts\":\"" << ts
           << "\",\"admin\":\"" << JsonEscape(admin)
           << "\",\"action\":\"" << JsonEscape(action)
           << "\",\"detail\":\"" << JsonEscape(detail) << "\"}\n";
    }
}

bool ChatServer::KickUser(const std::string& nick, const std::string& reason) {
    std::shared_ptr<SocketChannel> target;
    {
        std::lock_guard<std::mutex> lk(clientsMutex_);
        for (auto& [sock, cl] : clients_) {
            if (cl.auth && cl.nick == nick && !cl.isAdmin) {
                target = ChannelFor(sock);
                break;
            }
        }
    }
    if (!target) return false;
    repo_.RevokeResumeTokens(nick);  // the client must not silently resume
    EnqueueFinal(target, "SYSTEM: KICKED BY ADMIN. " + reason);
    return true;
}

bool ChatServer::DescribeUser(const std::string& nick, ClientSession& session) {
    std::lock_guard<std::mutex> lk(clientsMutex_);
    for (const auto& [sock, cl] : clients_) {
        if (cl.auth && cl.nick == nick) {
            session = cl;
            return true;
        }
    }
    return false;
}

void ChatServer::DisconnectByHwid(const std::string& hwid, const std::string& reason) {
    repo_.RevokeResumeTokensForHwid(hwid);
    std::vector<std::shared_ptr<SocketChannel>> targets;
    {
        std::lock_guard<std::mutex> lk(clientsMutex_);
        for (auto& [sock, cl] : clients_) {
            if (cl.auth && !cl.isAdmin && cl.hwid == hwid) {
                if (auto channel = ChannelFor(sock)) targets.push_back(channel);
            }
        }
    }
    for (auto& channel : targets) {
        EnqueueFinal(channel, "SYSTEM: ACCESO BLOQUEADO. " + reason);
    }
}

std::string ChatServer::BuildUsersSnapshot() {
    std::stringstream ss;
    bool first = true;
    std::lock_guard<std::mutex> lk(clientsMutex_);
    for (const auto& [sock, cl] : clients_) {
        if (!cl.auth) continue;
        if (!first) ss << ", ";
        ss << cl.nick;
        if (cl.isAdmin) ss << " [admin]";
        first = false;
    }
    return first ? "sin usuarios conectados" : ss.str();
}

void ChatServer::HeartbeatLoop() {
    int tick = 0;
    while (!stopping_.load()) {
        // 1 s ticks (in small steps so shutdown is not delayed).
        for (int i = 0; i < 10 && !stopping_.load(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (stopping_.load()) break;
        EnforceConnectionDeadlines();
        if (++tick < 30) continue;
        tick = 0;

        std::vector<std::shared_ptr<SocketChannel>> stale;
        {
            std::lock_guard<std::mutex> lk(clientsMutex_);
            time_t now = time(nullptr);
            for (auto& [sock, cl] : clients_) {
                if (!cl.auth) continue;
                if (now - cl.lastSeen > 90) {
                    if (auto channel = ChannelFor(sock)) stale.push_back(channel);
                } else {
                    SendLine(sock, "PING");
                }
            }
        }
        {
            // First-login connections are not in clients_ yet; keep them alive
            // (the client answers PONG) until their own deadline.
            std::vector<std::shared_ptr<SocketChannel>> firstLogin;
            {
                std::lock_guard<std::mutex> lk(channelsMutex_);
                for (auto& [sock, channel] : channels_)
                    if (channel->phase.load() == kPhaseFirstLogin && !channel->evicted.load())
                        firstLogin.push_back(channel);
            }
            for (auto& channel : firstLogin) {
                OutboundFrame ping;
                ping.type = kFrameTypeText;
                ping.payload = "PING";
                Enqueue(channel, std::move(ping));
            }
        }
        for (auto& channel : stale) {
            LogRuntime("HB", "Cliente " + std::to_string(channel->sock) + " sin respuesta; cerrando.");
            ShutdownChannel(channel);
        }
        PruneLoginFailures();
    }
}

int ChatServer::Run() {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif

    if (!river::HasRequiredServerConfig()) {
        std::cerr << "[CFG] Faltan variables obligatorias: THE_RIVER_AES_KEY (>= 32 caracteres) y "
                  << "THE_RIVER_ADMIN_BOOTSTRAP_PASSWORD." << std::endl;
        return 1;
    }

    if (!repo_.Open(dbPath_)) {
        std::cerr << "[DB] No se pudo abrir " << dbPath_ << std::endl;
        return 1;
    }
    if (!repo_.InitSchema()) {
        std::cerr << "[DB] No se pudo inicializar el esquema." << std::endl;
        return 1;
    }
    {
        const std::string secret = repo_.FakeSaltSecret();
        if (secret.size() < 32) {
            std::cerr << "[DB] No se pudo cargar el secreto de sales ficticias." << std::endl;
            return 1;
        }
        fakeSaltSecret_ = secret;
    }

    SocketHandle serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (!IsSocketValid(serverSocket)) {
        std::cerr << "[NET] No se pudo crear socket del servidor." << std::endl;
        return 1;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    const std::string bindAddress = river::BindAddress();
    if (inet_pton(AF_INET, bindAddress.c_str(), &addr.sin_addr) != 1) {
        std::cerr << "[NET] THE_RIVER_BIND_ADDR invalido: " << bindAddress << std::endl;
        return 1;
    }
    const int listenPort = river::ServerPort();
    addr.sin_port = htons(static_cast<std::uint16_t>(listenPort));

    int opt = 1;
    setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char*>(&opt), sizeof(opt));
    if (bind(serverSocket, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        std::cerr << "[NET] No se pudo hacer bind en " << bindAddress << ":" << listenPort << std::endl;
        return 1;
    }
    if (listen(serverSocket, 20) != 0) {
        std::cerr << "[NET] No se pudo escuchar conexiones." << std::endl;
        return 1;
    }

    LogRuntime("SYS", "THE RIVER SECURE SERVER ONLINE — " + bindAddress + ":" + std::to_string(listenPort));
    LogRuntime("CFG", "Admin predefinido: " + river::AdminUsername());
    if (river::DefaultUserPassword().empty()) {
        LogRuntime("CFG", "/newuser genera una clave inicial aleatoria de un solo uso por cuenta.");
    } else {
        LogRuntime("CFG", "AVISO: THE_RIVER_NEW_USER_PASSWORD definido: todas las cuentas nuevas comparten esa "
                          "clave inicial (cualquier invitado puede reclamar otra cuenta pendiente). Se recomienda "
                          "quitarla para que /newuser genere una clave aleatoria por cuenta.");
    }
    LogRuntime("HB",  "Heartbeat cada 30s, timeout 90s.");
    LogRuntime("NET", "Maximo de conexiones simultaneas: " + std::to_string(kMaxConcurrentConnections) +
                          " (sin autenticar: " + std::to_string(kMaxUnauthenticatedConnections) + ", plazo " +
                          std::to_string(kPreAuthDeadlineSeconds) + " s).");

    InstallStopHandlers();
    heartbeatThread_ = std::thread(&ChatServer::HeartbeatLoop, this);

    while (!g_stopRequested.load()) {
        // Poll the listening socket so a stop request is noticed within ~1 s.
        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(serverSocket, &readSet);
        timeval tv{};
        tv.tv_sec = 1;
        const int ready = select(static_cast<int>(serverSocket) + 1, &readSet, nullptr, nullptr, &tv);
        if (ready <= 0) {
            if (ready < 0 && !g_stopRequested.load())
                std::this_thread::sleep_for(std::chrono::milliseconds(50));  // EINTR or transient error
            continue;
        }

        sockaddr_in clientAddr{};
        socklen_t clientLen = sizeof(clientAddr);
        SocketHandle client = accept(serverSocket, (struct sockaddr*)&clientAddr, &clientLen);
        if (!IsSocketValid(client)) continue;

        // Hard ceiling on handler threads (includes evicted ones still
        // tearing down); the per-state caps are applied by AdmitNewConnection.
        if (openConnections_.load() >= kMaxConcurrentConnections + kMaxUnauthenticatedConnections ||
            !AdmitNewConnection()) {
            LogRuntime("NET", "Limite de conexiones alcanzado; rechazando cliente.");
            // Never registered, so a direct synchronous send is correct here.
            ::SendLine(client, "SYSTEM: SERVIDOR SATURADO. Intenta mas tarde.");
            CloseSocketHandle(client);
            continue;
        }
        ApplySocketTimeouts(client);
        openConnections_.fetch_add(1);

        char ip[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &clientAddr.sin_addr, ip, sizeof(ip));
        LogRuntime("CON", "Nueva conexion: " + std::string(ip));
        RegisterSocket(client);
        {
            std::lock_guard<std::mutex> lk(handlersMutex_);
            ++activeHandlers_;
        }
        try {
            std::thread(&ChatServer::HandleClient, this, client).detach();
        } catch (const std::exception&) {
            LogRuntime("NET", "No se pudo crear hilo para el cliente; cerrando.");
            UnregisterSocket(client);
            openConnections_.fetch_sub(1);
            HandlerFinished();
        }
    }

    // ---- Graceful shutdown ----
    LogRuntime("SYS", "Senal de parada recibida; apagando servidor...");
    stopping_.store(true);
    CloseSocketHandle(serverSocket);

    // Deliver the notice after whatever is already queued, then close.
    ShutdownAllClients("SYSTEM: SERVIDOR APAGANDOSE.");
    auto waitHandlers = [&](int millis) {
        std::unique_lock<std::mutex> lk(handlersMutex_);
        handlersCv_.wait_for(lk, std::chrono::milliseconds(millis), [&] { return activeHandlers_ == 0; });
        return activeHandlers_;
    };
    int remaining = waitHandlers(kShutdownGraceMillis);
    if (remaining > 0) {
        // Slow peers still draining: cut their streams so handlers exit.
        std::vector<std::shared_ptr<SocketChannel>> channels;
        {
            std::lock_guard<std::mutex> lk(channelsMutex_);
            for (auto& [sock, channel] : channels_) channels.push_back(channel);
        }
        for (auto& channel : channels) ShutdownChannel(channel);
        remaining = waitHandlers(kShutdownForceMillis);
    }
    if (remaining > 0)
        LogRuntime("SYS", std::to_string(remaining) + " hilos de cliente siguen activos al apagar.");

    if (heartbeatThread_.joinable()) heartbeatThread_.join();
    repo_.Close();
    LogRuntime("SYS", "Servidor detenido.");
    return 0;
}
