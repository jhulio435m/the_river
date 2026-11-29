#include "common/tor_connection.h"

#include <cerrno>
#include <cstdint>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

namespace {

std::mutex gTorLogMutex;

void AppendTorLog(const std::string& line) {
    std::lock_guard<std::mutex> lock(gTorLogMutex);
    std::ofstream out("tor_client_debug.log", std::ios::app);
    if (!out.is_open()) return;
    out << line << "\n";
}

bool RecvExact(SocketHandle sock, char* buffer, int totalBytes) {
    // The shared transport helper restarts recv() after EINTR.
    if (totalBytes <= 0) return true;
    if (::RecvExact(sock, buffer, static_cast<std::size_t>(totalBytes))) return true;
#ifdef _WIN32
    AppendTorLog("RecvExact fail wsa=" + std::to_string(WSAGetLastError()));
#else
    AppendTorLog("RecvExact fail errno=" + std::to_string(errno));
#endif
    return false;
}

}  // namespace

#ifdef _WIN32
#include <windows.h>
#include <urlmon.h>
#include <direct.h>
#pragma comment(lib, "urlmon.lib")
#else
#include <unistd.h>
#include <sys/types.h>
#include <signal.h>
#include <fcntl.h>
#include <poll.h>
#endif

namespace {

#ifdef _WIN32
HANDLE g_torProcessHandle = NULL;

bool FileExists(const std::string& path) {
    DWORD attrs = GetFileAttributesA(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

std::string ParentDir(const std::string& path) {
    size_t slash = path.find_last_of("\\/");
    if (slash == std::string::npos) return ".";
    return path.substr(0, slash);
}

void CopyIfPresent(const std::string& src, const std::string& dst) {
    if (!FileExists(src) || FileExists(dst)) return;
    if (CopyFileA(src.c_str(), dst.c_str(), TRUE)) {
        AppendTorLog("Tor bootstrap asset copied: " + src + " -> " + dst);
    }
}

std::string FindExistingTorBinary() {
    const std::vector<std::string> candidates = {
        "tor_bin\\tor.exe",
        "TorBin\\tor.exe",
        "..\\TorBin\\tor.exe",
        "..\\the_river\\TorBin\\tor.exe",
        "..\\CirculoServer\\tor.exe"
    };
    for (const std::string& candidate : candidates) {
        if (FileExists(candidate)) return candidate;
    }

    char resolved[MAX_PATH] = {0};
    DWORD found = SearchPathA(NULL, "tor.exe", NULL, MAX_PATH, resolved, NULL);
    if (found > 0 && found < MAX_PATH) {
        return resolved;
    }
    return {};
}

bool PrepareTorBootstrap(const std::string& torExe) {
    _mkdir("tor_bin");

    if (FileExists(torExe)) return true;

    std::string existingTor = FindExistingTorBinary();
    if (!existingTor.empty()) {
        AppendTorLog("Tor binary found locally: " + existingTor);
        CopyIfPresent(existingTor, torExe);

        std::string baseDir = ParentDir(existingTor);
        CopyIfPresent(baseDir + "\\geoip", "tor_bin\\geoip");
        CopyIfPresent(baseDir + "\\geoip6", "tor_bin\\geoip6");
        CopyIfPresent(baseDir + "\\torrc", "tor_bin\\torrc");
    }

    if (FileExists(torExe)) return true;

    AppendTorLog("Tor binary missing. Downloading bootstrap...");
    const char* torUrl = "https://github.com/the-river-project/tor-static/releases/download/v1.0/tor.exe";
    HRESULT hr = URLDownloadToFileA(NULL, torUrl, torExe.c_str(), 0, NULL);
    if (FAILED(hr)) {
        AppendTorLog("Bootstrap download failed. HRESULT=" + std::to_string(hr));
        return false;
    }
    return true;
}
#else
pid_t g_torPid = 0;

bool FileExists(const std::string& path) {
    return access(path.c_str(), F_OK) == 0;
}
#endif

// connect() interrupted by a signal keeps connecting in the background
// (POSIX): wait for it to finish instead of reporting a failure.
bool ConnectRestartingOnSignal(SocketHandle sock, const sockaddr_in& addr) {
    if (connect(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0) return true;
#ifdef _WIN32
    return false;
#else
    if (errno != EINTR) return false;
    while (true) {
        pollfd p{sock, POLLOUT, 0};
        const int r = poll(&p, 1, 30000);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        int soError = 0;
        socklen_t len = sizeof(soError);
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &soError, &len) != 0) return false;
        errno = soError;
        return soError == 0;
    }
#endif
}

bool ProbeProxyListening(const std::string& ip, int port) {
    SocketHandle s = CreateTcpSocket();
    if (!IsSocketValid(s)) return false;

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);

    // Timeout corto para verificación
#ifdef _WIN32
    DWORD timeout = 500;
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));
#endif

    bool ok = (connect(s, (struct sockaddr*)&addr, sizeof(addr)) == 0);
    CloseSocketHandle(s);
    return ok;
}

}

bool IsTorProxyReachable(const std::string& ip, int port) {
    return ProbeProxyListening(ip, port);
}

bool EnsureLocalTorIsRunning() {
    if (ProbeProxyListening("127.0.0.1", 9050)) {
        AppendTorLog("Tor proxy already active on 9050.");
        return true;
    }

    AppendTorLog("Tor proxy not found. Initializing auto-deploy...");

#ifdef _WIN32
    const std::string torExe = "tor_bin\\tor.exe";
    if (!PrepareTorBootstrap(torExe)) {
        return false;
    }

    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE; // Ejecución invisible

    std::string cmd = torExe + " --SocksPort 9050 --DataDirectory tor_data";
    if (CreateProcessA(NULL, cmd.data(), NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, "tor_bin", &si, &pi)) {
        g_torProcessHandle = pi.hProcess;
        CloseHandle(pi.hThread);
        AppendTorLog("Local Tor process started invisibly.");
        return true;
    }
#else
    const std::string serverTorConfig = "tor_server_wsl.conf";
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        int devNull = open("/dev/null", O_RDWR);
        if (devNull >= 0) {
            dup2(devNull, STDIN_FILENO);
            dup2(devNull, STDOUT_FILENO);
            dup2(devNull, STDERR_FILENO);
            if (devNull > STDERR_FILENO) close(devNull);
        }

        std::string torBin = "tor";
        if (FileExists("tor_bin/tor")) {
            torBin = "tor_bin/tor";
        } else if (FileExists("./tor")) {
            torBin = "./tor";
        }

        if (FileExists(serverTorConfig)) {
            execlp(torBin.c_str(), "tor", "-f", serverTorConfig.c_str(), (char*)nullptr);
        } else {
            // Ignore the system /etc/tor/torrc: distro configs often set "User tor",
            // which makes an unprivileged tor exit immediately.
            execlp(torBin.c_str(), "tor", "--ignore-missing-torrc", "-f", "tor_data/torrc",
                   "--SocksPort", "9050", "--DataDirectory", "tor_data", (char*)nullptr);
        }
        _exit(127);
    }

    if (pid <= 0) {
        AppendTorLog("Linux Tor auto-start fork failed.");
        return false;
    }

    g_torPid = pid;
    AppendTorLog("Linux Tor process started pid=" + std::to_string(pid));
    for (int i = 0; i < 30; ++i) {
        if (ProbeProxyListening("127.0.0.1", 9050)) return true;
        usleep(200000);
    }
    AppendTorLog("Linux Tor process did not expose SocksPort 9050 in time.");
#endif

    return false;
}

void TerminateLocalTor() {
#ifdef _WIN32
    if (g_torProcessHandle) {
        TerminateProcess(g_torProcessHandle, 0);
        CloseHandle(g_torProcessHandle);
        g_torProcessHandle = NULL;
        AppendTorLog("Local Tor process terminated.");
    }
#endif
}

SocketHandle ConnectViaTor(const TorEndpoint& endpoint, int recvTimeoutSeconds) {
    AppendTorLog("ConnectViaTor begin onion=" + endpoint.onionAddress +
                 " proxy=" + endpoint.proxyIp + ":" + std::to_string(endpoint.proxyPort));
    // Not inherited by the helpers the client spawns (file pickers, openers).
    SocketHandle sock = CreateTcpSocket();
    if (!IsSocketValid(sock)) {
        AppendTorLog("socket() invalid");
        return kInvalidSocket;
    }

#ifdef _WIN32
    DWORD timeoutMs = static_cast<DWORD>(recvTimeoutSeconds * 1000);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeoutMs, sizeof(timeoutMs));
#else
    struct timeval tv{recvTimeoutSeconds, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(endpoint.proxyPort);
    inet_pton(AF_INET, endpoint.proxyIp.c_str(), &addr.sin_addr);

    if (!ConnectRestartingOnSignal(sock, addr)) {
#ifdef _WIN32
        AppendTorLog("connect(proxy) failed wsa=" + std::to_string(WSAGetLastError()));
#else
        AppendTorLog("connect(proxy) failed errno=" + std::to_string(errno));
#endif
        CloseSocketHandle(sock);
        return kInvalidSocket;
    }
    AppendTorLog("connect(proxy) ok");

    char hello[] = {0x05, 0x01, 0x00};
    if (!SendAll(sock, hello, sizeof(hello))) {
        AppendTorLog("send(hello) failed");
        CloseSocketHandle(sock);
        return kInvalidSocket;
    }
    AppendTorLog("send(hello) ok");

    char greetingReply[2];
    if (!RecvExact(sock, greetingReply, 2) || greetingReply[1] != 0x00) {
        AppendTorLog("greeting reply failed ver=" +
                     std::to_string((unsigned char)greetingReply[0]) +
                     " method=" + std::to_string((unsigned char)greetingReply[1]));
        CloseSocketHandle(sock);
        return kInvalidSocket;
    }
    AppendTorLog("greeting reply ok");

    std::vector<char> request = {0x05, 0x01, 0x00, 0x03};
    request.push_back((char)endpoint.onionAddress.size());
    for (char c : endpoint.onionAddress) request.push_back(c);
    request.push_back((char)((endpoint.onionPort >> 8) & 0xFF));
    request.push_back((char)(endpoint.onionPort & 0xFF));
    if (!SendAll(sock, request.data(), request.size())) {
        AppendTorLog("send(connect request) failed");
        CloseSocketHandle(sock);
        return kInvalidSocket;
    }
    AppendTorLog("send(connect request) ok");

    char replyHead[4];
    if (!RecvExact(sock, replyHead, 4) || replyHead[1] != 0x00) {
        AppendTorLog("connect reply failed ver=" +
                     std::to_string((unsigned char)replyHead[0]) +
                     " rep=" + std::to_string((unsigned char)replyHead[1]) +
                     " atyp=" + std::to_string((unsigned char)replyHead[3]));
        CloseSocketHandle(sock);
        return kInvalidSocket;
    }
    AppendTorLog("connect reply head ok atyp=" + std::to_string((unsigned char)replyHead[3]));

    int addrBytes = 0;
    unsigned char atyp = static_cast<unsigned char>(replyHead[3]);
    if (atyp == 0x01) {
        addrBytes = 4;
    } else if (atyp == 0x03) {
        char domainLen = 0;
        if (!RecvExact(sock, &domainLen, 1)) {
            AppendTorLog("recv(domain len) failed");
            CloseSocketHandle(sock);
            return kInvalidSocket;
        }
        addrBytes = static_cast<unsigned char>(domainLen);
        AppendTorLog("domain len=" + std::to_string(addrBytes));
    } else if (atyp == 0x04) {
        addrBytes = 16;
    } else {
        AppendTorLog("unsupported atyp=" + std::to_string(atyp));
        CloseSocketHandle(sock);
        return kInvalidSocket;
    }

    std::vector<char> tail(addrBytes + 2);
    if (!tail.empty() && !RecvExact(sock, tail.data(), (int)tail.size())) {
        AppendTorLog("recv(reply tail) failed bytes=" + std::to_string((int)tail.size()));
        CloseSocketHandle(sock);
        return kInvalidSocket;
    }

    AppendTorLog("ConnectViaTor success");
    return sock;
}
