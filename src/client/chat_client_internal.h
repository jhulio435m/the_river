#pragma once

// Internal to the ChatClient implementation (chat_client*.cpp): limits,
// diagnostics log and small helpers shared by its feature files. Not a public
// header.

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <vector>

#include <openssl/evp.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "client/attachment_utils.h"
#include "client/platform_runtime.h"
#include "common/base64.h"
#include "common/e2e_crypto.h"
#include "common/scram.h"
#include "common/security_utils.h"
#include "common/shared_config.h"
#include "common/tor_connection.h"
#include "client/chat_client.h"

namespace river::client_detail {

inline std::mutex gClientLogMutex;
inline std::atomic<unsigned long long> gAttachmentCounter{0};

// Diagnostics only: off unless THE_RIVER_CLIENT_LOG=1. Callers must log structural
// events (connection state, frame sizes, line kinds) and never message contents,
// credentials, usernames, session ids or attachment names/paths.
inline bool ClientLogEnabled() {
    static const bool enabled = [] {
        const char* value = std::getenv("THE_RIVER_CLIENT_LOG");
        return value != nullptr && std::string(value) == "1";
    }();
    return enabled;
}

inline void AppendClientLog(const std::string& line) {
    if (!ClientLogEnabled()) return;
    std::lock_guard<std::mutex> lock(gClientLogMutex);
    std::ofstream out("client_runtime.log", std::ios::app);
    if (!out.is_open()) return;
    out << line << "\n";
}

// Liveness of the server link. The socket's receive timeout is only a polling
// interval: an expiry with nothing received means "idle", not "dead". Once
// authenticated the client sends its own PING after keepaliveSec without any
// frame (the server PINGs every 30 s and answers PING with PONG), and the link
// is declared dead only after deadSec without a single frame.
struct LinkTimings {
    int pollSec = 10;
    int keepaliveSec = 45;
    int deadSec = 90;
};

// THE_RIVER_CLIENT_LINK_TIMEOUTS="<poll>,<keepalive>,<dead>" (seconds) overrides
// the defaults. Test-only knob (tests/e2e_client_tests.cpp uses it to exercise
// the keepalive and dead-link paths in a few seconds); not meant for users.
inline LinkTimings ClientLinkTimings() {
    static const LinkTimings timings = [] {
        LinkTimings t;
        const char* value = std::getenv("THE_RIVER_CLIENT_LINK_TIMEOUTS");
        if (value == nullptr) return t;
        int poll = 0, keepalive = 0, dead = 0;
        if (std::sscanf(value, "%d,%d,%d", &poll, &keepalive, &dead) == 3 && poll > 0 && keepalive > 0 &&
            dead > keepalive) {
            t.pollSec = poll;
            t.keepaliveSec = keepalive;
            t.deadSec = dead;
        }
        return t;
    }();
    return timings;
}

inline void SetSocketRecvTimeout(SocketHandle sock, int seconds) {
#ifdef _WIN32
    DWORD timeoutMs = static_cast<DWORD>(seconds) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));
#else
    timeval tv{};
    tv.tv_sec = seconds;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
}

// Server notices shown on the login screen (the text after "SYSTEM: "): the
// server speaks Spanish; known notices get their English text, an admin's free
// text reason after them is kept as is.
inline UiText ServerNoticeText(const std::string& notice) {
    static const std::pair<const char*, const char*> kKnown[] = {
        {"SESION REEMPLAZADA. Tu identidad inicio sesion desde otra conexion.",
         "SESSION REPLACED. Your identity signed in from another connection."},
        {"TIEMPO DE AUTENTICACION AGOTADO.", "AUTHENTICATION TIME LIMIT EXCEEDED."},
        {"LIMITE DE TRAFICO EXCEDIDO.", "TRAFFIC LIMIT EXCEEDED."},
        {"ACCESO BLOQUEADO.", "ACCESS BLOCKED."},
        {"SESION REEMPLAZADA.", "SESSION REPLACED."},
    };
    for (const auto& [es, en] : kKnown) {
        const std::string prefix = es;
        if (notice.compare(0, prefix.size(), prefix) == 0) return UiText(en + notice.substr(prefix.size()), notice);
    }
    return UiText(notice);
}

inline std::string GenerateAttachmentId() {
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return "att" + std::to_string(now) + "_" + std::to_string(gAttachmentCounter.fetch_add(1));
}

inline std::vector<std::string> SplitByDelimiter(const std::string& value, char delimiter) {
    std::vector<std::string> parts;
    std::stringstream ss(value);
    std::string part;
    while (std::getline(ss, part, delimiter)) parts.push_back(part);
    return parts;
}

inline std::string BytesToHex(const unsigned char* data, std::size_t size) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        out.push_back(hex[(data[i] >> 4) & 0x0f]);
        out.push_back(hex[data[i] & 0x0f]);
    }
    return out;
}

inline std::string HashFileSha256(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input.is_open()) return "";

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) return "";

    std::vector<char> buffer(kAttachmentBinaryChunkBytes);
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1;
    while (ok && input.good()) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize got = input.gcount();
        if (got > 0) {
            ok = EVP_DigestUpdate(ctx, buffer.data(), static_cast<std::size_t>(got)) == 1;
        }
    }

    unsigned char digest[EVP_MAX_MD_SIZE] = {};
    unsigned int digestLen = 0;
    ok = ok && EVP_DigestFinal_ex(ctx, digest, &digestLen) == 1;
    EVP_MD_CTX_free(ctx);
    return ok ? BytesToHex(digest, digestLen) : "";
}

inline constexpr std::size_t kMaxRoomTextBytes = 8 * 1024;  // spec 4.1 payload limit
inline constexpr std::size_t kMaxPendingPerPeer = 64;            // outgoing, waiting for a key
inline constexpr std::size_t kMaxPendingIncomingPerPeer = 256;   // server queues <= 200 offline PMs
inline constexpr std::size_t kMaxPendingIncomingTotal = 2000;
inline constexpr std::size_t kMaxKeyGetNamesPerLine = 50;
inline constexpr long long kKeyBatchWindowMs = 60;
inline constexpr std::size_t kMaxHeldPerPeer = 64;
inline constexpr std::size_t kMaxHeldUploadsPerPeer = 8;
inline constexpr int kMaxConcurrentUploads = 2;
inline constexpr std::size_t kMaxQueuedUploads = 8;
inline constexpr int kFatalAuthBackoffSeconds = 30;
inline constexpr int kTransientBackoffSeconds = 5;   // auth timeout / traffic limit
inline constexpr int kKeyLookupRetrySeconds = 61;    // server key-lookup budget is per minute
inline constexpr std::size_t kMaxSeenFileLines = 200000;
inline constexpr const char* kUnverifiedPrefix = "[clave no verificada] ";
inline constexpr const char* kKnownKeysFile = "river_known_keys.txt";
inline constexpr int kMaxKnownKeyLines = 10000;
inline constexpr const char* kIncompatibleServerError = "Servidor incompatible (se requiere protocolo 2).";
inline constexpr const char* kIncompatibleServerErrorEn = "Incompatible server (protocol 2 required).";

inline bool FileExists(const std::string& path) {
    if (path.empty()) return false;
    std::ifstream input(path, std::ios::binary);
    return input.is_open();
}

// Attachment ids travel in ':'-separated lines and '|'-separated control
// strings and end up in cache file names, so only a conservative alphabet is
// accepted (our own ids are "att<ms>_<n>").
inline bool IsValidAttachmentId(const std::string& id) {
    if (id.empty() || id.size() > 80 || id[0] == '.') return false;
    for (unsigned char c : id) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return false;
    }
    return true;
}

inline bool ParseUnixTs(const std::string& value, long long& out) {
    if (value.empty() || value.size() > 18) return false;
    long long result = 0;
    for (char c : value) {
        if (c < '0' || c > '9') return false;
        result = result * 10 + (c - '0');
    }
    out = result;
    return true;
}

inline bool ParseIterations(const std::string& value, int& out) {
    if (value.empty() || value.size() > 9) return false;
    int result = 0;
    for (char c : value) {
        if (c < '0' || c > '9') return false;
        result = result * 10 + (c - '0');
    }
    out = result;
    return true;
}

// "<from>:<unixTs>:<payload>" (the part after "MSG:", "HIST:", "PM2:", "PMX:").
inline bool SplitSenderTsPayload(const std::string& rest, std::string& from, long long& ts, std::string& payload) {
    const std::size_t first = rest.find(':');
    if (first == std::string::npos || first == 0) return false;
    const std::size_t second = rest.find(':', first + 1);
    if (second == std::string::npos) return false;
    from = rest.substr(0, first);
    if (!ParseUnixTs(rest.substr(first + 1, second - first - 1), ts)) return false;
    payload = rest.substr(second + 1);
    return true;
}

// True if the banner advertises exactly protocol 2 ("PROTO=2", not "PROTO=20").
inline bool BannerHasProto2(const std::string& line) {
    std::size_t pos = line.find("PROTO=2");
    while (pos != std::string::npos) {
        const std::size_t end = pos + 7;
        if (end >= line.size() || line[end] < '0' || line[end] > '9') return true;
        pos = line.find("PROTO=2", end);
    }
    return false;
}

inline void WipeString(std::string& value) {
    for (char& c : value) c = '\0';
    value.clear();
}

// True on the thread running ReceiveLoop (key requests made there are batched).
inline thread_local bool tlsOnReceiveThread = false;

// True when the socket becomes readable (or fails) within timeoutMs.
inline bool SocketReadable(SocketHandle sock, int timeoutMs) {
    if (timeoutMs < 0) timeoutMs = 0;
#ifdef _WIN32
    WSAPOLLFD p{};
    p.fd = sock;
    p.events = POLLRDNORM;
    return WSAPoll(&p, 1, timeoutMs) != 0;
#else
    pollfd p{sock, POLLIN, 0};
    return ::poll(&p, 1, timeoutMs) != 0;
#endif
}

inline bool IsLowerHex(const std::string& value, std::size_t size) {
    if (value.size() != size) return false;
    for (char c : value) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

inline long long NowUnix() {
    return static_cast<long long>(std::time(nullptr));
}

// Creates `path` only if it does not exist yet (O_EXCL); never truncates.
inline bool CreateFileExclusive(const std::string& path) {
#ifdef _WIN32
    const int fd = _open(path.c_str(), _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0) return false;
    _close(fd);
#else
    const int fd = ::open(path.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    ::close(fd);
#endif
    return true;
}

// Server control lines always start with "SYSTEM:"; matching only those keeps
// chat text or nicknames (e.g. "ACTUALIZADO se unio") from triggering state changes.
inline bool IsSystemNotice(const std::string& line, const char* token) {
    return line.rfind("SYSTEM:", 0) == 0 && line.find(token) != std::string::npos;
}

}  // namespace river::client_detail
