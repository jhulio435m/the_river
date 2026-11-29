// ChatClient lifecycle, connection loop and dispatch of server lines.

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

ChatClient::ChatClient(ChatState& state) : state_(state) {}

ChatClient::~ChatClient() {
    Stop();
}

void ChatClient::Start() {
    if (networkThread_.joinable()) return;
    stopRequested_.store(false);
    state_.SetStatusDetail(UiText("Initializing secure client...", "Inicializando cliente seguro..."));
    state_.ClearLastError();
    networkThread_ = std::thread(&ChatClient::NetworkLoop, this);
}

void ChatClient::Stop() {
    stopRequested_.store(true);
    DetachCurrentSocket(false);
    if (networkThread_.joinable()) networkThread_.join();
    ReapFinishedUploads(true);
    ClearE2EState(false);
}

void ChatClient::Logout() {
    // Tell the server first so this device's 2FA resume token is revoked.
    if (authVerified_.load()) SendRawLine("[LOGOUT]\n");
    ForgetSessionCredentials();
    state_.ClearTwoFactorSetup();
    QueueAutoLogin("", "");
    {
        std::lock_guard<std::mutex> lock(reloginMutex_);
        WipeString(pendingLoginUser_);
        WipeString(pendingLoginPass_);
        WipeString(pendingEnrollCode_);
    }
    ResetAuthExchange();
    ClearE2EState(false);
    SetCurrentUser("");
    state_.SetLastPrivatePeer("");
    state_.AddSystemLog("SYSTEM: Sesion cerrada localmente.");
    DetachCurrentSocket(true);
}

void ChatClient::RememberSessionCredentials() {
    std::lock_guard<std::mutex> lock(reloginMutex_);
    // After a first-login change the fresh credentials live in the auto-login queue.
    if (!queuedLoginUser_.empty() && !queuedLoginPass_.empty()) {
        rememberedUser_ = queuedLoginUser_;
        rememberedPass_ = queuedLoginPass_;
    } else if (!pendingLoginUser_.empty() && !pendingLoginPass_.empty()) {
        rememberedUser_ = pendingLoginUser_;
        rememberedPass_ = pendingLoginPass_;
    }
}

void ChatClient::ForgetSessionCredentials() {
    std::lock_guard<std::mutex> lock(reloginMutex_);
    WipeString(rememberedUser_);
    WipeString(rememberedPass_);
    WipeString(resumeToken_);
}

bool ChatClient::ConsumeRememberedCredentials(std::string& user, std::string& pass) {
    std::lock_guard<std::mutex> lock(reloginMutex_);
    if (rememberedUser_.empty() || rememberedPass_.empty()) return false;
    user = rememberedUser_;
    pass = rememberedPass_;
    return true;
}

void ChatClient::HandleServerPong() {
    std::lock_guard<std::mutex> lock(pingMutex_);
    if (!pingOutstanding_) return;
    pingOutstanding_ = false;
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - pingSentAt_).count();
    state_.AddSystemLog("SYSTEM: PONG recibido. Latencia ida y vuelta: " + std::to_string(elapsed) + " ms.");
}

int ChatClient::SendRawLine(const std::string& payload) {
    std::lock_guard<std::mutex> lock(socketMutex_);
    if (!IsSocketValid(socket_)) return -1;

    std::string framePayload = payload;
    while (!framePayload.empty() && (framePayload.back() == '\n' || framePayload.back() == '\r')) {
        framePayload.pop_back();
    }

    if (!SendTextFrame(socket_, framePayload)) {
#ifdef _WIN32
        AppendClientLog("SendRawLine failed err=" + std::to_string(WSAGetLastError()));
#else
        AppendClientLog("SendRawLine failed err=" + std::to_string(errno));
#endif
        return -1;
    }

    AppendClientLog("SendRawLine ok bytes=" + std::to_string(framePayload.size()));
    return static_cast<int>(framePayload.size());
}

void ChatClient::DetachCurrentSocket(bool graceful) {
    std::lock_guard<std::mutex> lock(socketMutex_);
    if (!IsSocketValid(socket_)) return;
#ifdef _WIN32
    shutdown(socket_, graceful ? SD_SEND : SD_BOTH);
#else
    shutdown(socket_, graceful ? SHUT_WR : SHUT_RDWR);
#endif
    socket_ = kInvalidSocket;
}

bool ChatClient::IsCurrentSocket(SocketHandle sock) const {
    std::lock_guard<std::mutex> lock(socketMutex_);
    return socket_ == sock;
}

void ChatClient::CloseCurrentSocket() {
    std::lock_guard<std::mutex> lock(socketMutex_);
    if (!IsSocketValid(socket_)) return;
#ifdef _WIN32
    shutdown(socket_, SD_BOTH);
#else
    shutdown(socket_, SHUT_RDWR);
#endif
    CloseSocketHandle(socket_);
    socket_ = kInvalidSocket;
}

bool ChatClient::SendPing() {
    if (!authVerified_.load()) {
        // The server does not answer PING before AUTH_OK.
        state_.SetLastError(UiText("No authenticated session: PING unavailable.",
                                   "Sin sesion autenticada: PING no disponible."));
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(pingMutex_);
        pingOutstanding_ = true;
        pingSentAt_ = std::chrono::steady_clock::now();
    }
    if (SendRawLine("PING\n") < 0) {
        std::lock_guard<std::mutex> lock(pingMutex_);
        pingOutstanding_ = false;
        state_.SetLastError(UiText("Could not send PING to the server.", "No se pudo enviar PING al servidor."));
        return false;
    }
    return true;
}

bool ChatClient::SendChatMessage(const std::string& /*user*/, const std::string& input) {
    if (input.size() > kMaxRoomTextBytes) {
        state_.SetLastError(UiText("Message too long (8 KiB maximum).", "Mensaje demasiado largo (maximo 8 KiB)."));
        return false;
    }
    if (SendRawLine("[MSG]:" + river::base64::EncodeString(input) + "\n") < 0) {
        state_.SetLastError(UiText("Could not send the message. Channel unavailable.",
                                   "No se pudo enviar el mensaje. Canal no disponible."));
        return false;
    }
    return true;
}

void ChatClient::HandleRoomLine(const std::string& rest, bool fromHistory) {
    std::string from;
    std::string payload;
    long long ts = 0;
    if (!SplitSenderTsPayload(rest, from, ts, payload)) return;
    std::string text;
    if (!river::base64::DecodeToString(payload, text)) text = "[mensaje ilegible]";
    state_.AddRoomMessage(from, text, ts, fromHistory, CurrentUser());
}

// ---------------------------------------------------------------------------
// Attachments
// ---------------------------------------------------------------------------

void ChatClient::ReceiveLoop(SocketHandle sock) {
    AppendClientLog("ReceiveLoop start");
    const LinkTimings timings = ClientLinkTimings();
    SetSocketRecvTimeout(sock, timings.pollSec);
    auto lastFrameAt = std::chrono::steady_clock::now();
    bool keepaliveSent = false;
    std::chrono::steady_clock::time_point detachedAt{};
    while (!stopRequested_.load()) {
        if (!IsCurrentSocket(sock)) {
            const auto now = std::chrono::steady_clock::now();
            if (detachedAt == std::chrono::steady_clock::time_point{}) {
                detachedAt = now;
            } else if (now - detachedAt > std::chrono::seconds(3)) {
                break;  // the server did not close: give up waiting
            }
        }
        // Key requests made while handling a burst of lines (e.g. the offline
        // PMs after login) are coalesced: they go out as batch KEY_GET lines
        // once no further line arrives within kKeyBatchWindowMs, the window
        // expires, or a line is full.
        while (true) {
            std::size_t queued = 0;
            std::chrono::steady_clock::time_point since;
            {
                std::lock_guard<std::mutex> lock(peerMutex_);
                queued = keyRequestQueue_.size();
                since = keyQueueSince_;
            }
            if (queued == 0) {
                // Names the server left unanswered (key-lookup budget) are asked again later.
                std::chrono::steady_clock::time_point retryAt;
                bool retry = false;
                {
                    std::lock_guard<std::mutex> lock(peerMutex_);
                    retry = keyRetryPending_;
                    retryAt = keyRetryAt_;
                }
                if (!retry) break;
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                    retryAt - std::chrono::steady_clock::now()).count();
                if (left > 0 && SocketReadable(sock, static_cast<int>(std::min<long long>(left, 1000)))) break;
                if (left > 0) continue;
                {
                    std::lock_guard<std::mutex> lock(peerMutex_);
                    keyRetryPending_ = false;
                    keyRequestQueue_.assign(keyRequestsInFlight_.begin(), keyRequestsInFlight_.end());
                    keyQueueSince_ = std::chrono::steady_clock::now();
                }
                FlushKeyRequests();
                break;
            }
            const auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - since).count();
            if (queued >= kMaxKeyGetNamesPerLine || waited >= kKeyBatchWindowMs ||
                !SocketReadable(sock, static_cast<int>(kKeyBatchWindowMs - waited))) {
                FlushKeyRequests();
            }
            break;
        }
        std::uint16_t frameType = 0;
        std::string line;
        const RecvStatus status = RecvFrameOrTimeout(sock, frameType, line, 1024 * 1024);
        if (status == RecvStatus::kTimeout) {
            // Idle link (SO_RCVTIMEO is only the polling interval).
            const auto idleSec = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - lastFrameAt).count();
            if (idleSec >= timings.deadSec) {
                AppendClientLog("ReceiveLoop link silent for " + std::to_string(idleSec) + " s; closing");
                break;
            }
            if (!keepaliveSent && idleSec >= timings.keepaliveSec && authVerified_.load()) {
                // Silent keep-alive: the PONG is ignored (no /ping outstanding).
                AppendClientLog("ReceiveLoop keepalive PING");
                keepaliveSent = SendRawLine("PING\n") >= 0;
            }
            continue;
        }
        if (status != RecvStatus::kOk) {
#ifdef _WIN32
            AppendClientLog("ReceiveLoop frame read failed wsa=" + std::to_string(WSAGetLastError()));
#else
            AppendClientLog("ReceiveLoop frame read failed errno=" + std::to_string(errno));
#endif
            break;
        }
        lastFrameAt = std::chrono::steady_clock::now();
        keepaliveSent = false;
        // Detached by /logout: keep reading until the server closes (so the
        // close is clean) but do not act on what still arrives.
        if (!IsCurrentSocket(sock)) continue;

        if (frameType == kFrameTypeAttachmentChunk) {
            HandleAttachmentChunkFrame(line);
            continue;
        }
        if (frameType != kFrameTypeText) {
            AppendClientLog("ReceiveLoop unsupported frame type=" + std::to_string(frameType));
            continue;
        }

        AppendClientLog("ReceiveLoop frame bytes=" + std::to_string(line.size()));
        if (DispatchServerLine(line) == LineFlow::Disconnect) break;
    }
    AppendClientLog("ReceiveLoop end");
}

void ChatClient::NetworkLoop() {
    AppendClientLog("NetworkLoop start");
    while (!stopRequested_.load()) {
        CloseCurrentSocket();
        bool hadIdentity = !CurrentUser().empty();
        if (!river::HasRequiredClientConfig()) {
            state_.SetConnectionState(ConnState::DISCONNECTED);
            state_.SetAuthenticated(false);
            state_.SetStatusDetail(UiText("Set THE_RIVER_ONION before connecting.",
                                          "Configura THE_RIVER_ONION antes de conectar."));
            state_.SetLastError(UiText("Missing local configuration: THE_RIVER_ONION (the server's .onion address).",
                                       "Falta la configuracion local: THE_RIVER_ONION (direccion .onion del servidor)."));
            AppendClientLog("NetworkLoop missing private config");
            ApplyStickyAuthError();
            std::this_thread::sleep_for(std::chrono::seconds(2));
            continue;
        }
        state_.SetConnectionState(hadIdentity ? ConnState::RECONNECTING : ConnState::CONNECTING);
        state_.SetAuthenticated(false);
        state_.SetMustChangeCredentials(false);
        state_.SetAuthActionPending(false);
        state_.SetCredentialChangePending(false);
        state_.SetStatusDetail(hadIdentity ? UiText("Re-establishing the Tor link...", "Restableciendo enlace Tor...")
                                            : UiText("Connecting to the Tor network...", "Conectando a la red Tor..."));
        AppendClientLog("NetworkLoop CONNECTING");

        const int proxyPort = river::TorProxyPort();
        TorEndpoint endpoint{
            river::kTorProxyIp,
            proxyPort,
            river::OnionAddress(),
            static_cast<unsigned short>(river::kTorOnionPort)
        };
        // Auto-start only manages a Tor on the default SocksPort; with a custom
        // THE_RIVER_TOR_PROXY_PORT the proxy is the user's responsibility.
        if (proxyPort == river::kTorProxyPort && !IsTorProxyReachable(river::kTorProxyIp, proxyPort)) {
            AppendClientLog("NetworkLoop Tor proxy missing, attempting auto-start");
            EnsureLocalTorIsRunning();
        }
        SocketHandle sock = ConnectViaTor(endpoint);
        if (!IsSocketValid(sock)) {
            AppendClientLog("NetworkLoop ConnectViaTor failed");
            state_.SetConnectionState(ConnState::DISCONNECTED);
            if (IsTermuxEnvironment() && !IsTorProxyReachable(river::kTorProxyIp, proxyPort)) {
                state_.SetStatusDetail(UiText("No local Tor proxy detected at 127.0.0.1:" + std::to_string(proxyPort) + ".",
                                              "No se detecto un proxy Tor local en 127.0.0.1:" + std::to_string(proxyPort) + "."));
                state_.SetLastError(UiText(
                    "On Termux start tor before the client: run run_termux_client.sh with --start-tor or start tor manually.",
                    "En Termux debes iniciar tor antes del cliente. Ejecuta el script run_termux_client.sh con --start-tor o arranca tor manualmente."));
            } else {
                state_.SetStatusDetail(UiText("Could not open an onion circuit to the server.",
                                              "No se pudo abrir un circuito onion hacia el servidor."));
                state_.SetLastError(UiText("Tor unavailable or the hidden service is not responding.",
                                           "Tor no disponible o hidden service sin respuesta."));
            }
            ApplyStickyAuthError();
            for (int i = 0; i < 50 && !stopRequested_.load(); ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }

        bannerState_.store(0);
        inHistory_ = false;
        ResetAuthExchange();
        connGeneration_.fetch_add(1);
        reconnectDelaySeconds_.store(0);
        {
            std::lock_guard<std::mutex> lock(socketMutex_);
            socket_ = sock;
        }
        AppendClientLog("NetworkLoop TOR_OK");
        state_.SetConnectionState(ConnState::TOR_READY);
        state_.SetStatusDetail(UiText("Tor channel ready. Waiting for the server banner...",
                                      "Canal Tor listo. Esperando banner del servidor..."));
        state_.ClearLastError();
        ApplyStickyAuthError();
        tlsOnReceiveThread = true;
        ReceiveLoop(sock);
        tlsOnReceiveThread = false;
        // This thread owns `sock`: close it here, whether or not another
        // thread detached it meanwhile (Logout/Stop/FailAuthFatal).
        {
            std::lock_guard<std::mutex> lock(socketMutex_);
            if (socket_ == sock) socket_ = kInvalidSocket;
        }
#ifdef _WIN32
        shutdown(sock, SD_BOTH);
#else
        shutdown(sock, SHUT_RDWR);
#endif
        CloseSocketHandle(sock);
        connGeneration_.fetch_add(1);  // aborts uploads still streaming to the old link
        ClearQueuedUploads();
        FailPendingIncomingAttachments("Enlace perdido durante la transferencia del adjunto.");
        // Identity keys live only while logged in; the next login reloads them.
        ClearE2EState(true);
        ResetAuthExchange();
        bannerState_.store(0);
        state_.SetAuthenticated(false);
        state_.SetConnectionState(ConnState::DISCONNECTED);
        state_.SetAuthActionPending(false);
        state_.SetCredentialChangePending(false);
        state_.SetStatusDetail(UiText("Channel closed. Retrying the link...", "Canal cerrado. Reintentando enlace..."));
        AppendClientLog("NetworkLoop DISCONNECTED");
        const int delay = reconnectDelaySeconds_.exchange(0);
        if (delay > 0) {
            AppendClientLog("NetworkLoop reconnect backoff");
            state_.SetStatusDetail(UiText("Retrying the link in " + std::to_string(delay) + " s.",
                                          "Reintento del enlace en " + std::to_string(delay) + " s."));
            ApplyStickyAuthError();
            for (int i = 0; i < delay * 10 && !stopRequested_.load() && !backoffCancel_.load(); ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    AppendClientLog("NetworkLoop end");
}
