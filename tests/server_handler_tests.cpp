// Tests rely on assert() side effects; keep them active in every build type.
#undef NDEBUG
// Server command handlers tested in-process, without TCP or a server process:
// each "client" is one end of a socketpair registered with the real
// ChatServer, the clock is fixed, and handlers are called directly. A failure
// names the handler and the exact input (time, step, code) that broke it.
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include "common/base64.h"
#include "common/device_key.h"
#include "common/net_platform.h"
#include "common/security_utils.h"
#include "common/totp.h"
#include "server/chat_server.h"

class ChatServerTestPeer {
public:
    using Flow = ChatServer::Flow;
    using Connection = ChatServer::Connection;

    struct Link {
        Connection conn;
        int remote = -1;
    };

    ChatServerTestPeer()
        : dbPath_(TempPath(".db")), logPath_(TempPath(".log")), server_(dbPath_, logPath_) {
        assert(server_.repo_.Open(dbPath_) && server_.repo_.InitSchema());
        server_.SetClockForTesting([this] { return now; });
    }
    ~ChatServerTestPeer() {
        for (Link* l : open_) Close(*l);
        server_.repo_.Close();
        std::remove(dbPath_.c_str());
        std::remove(logPath_.c_str());
    }

    long long now = 0;  // Unix time seen by the server

    UserRepository& Repo() { return server_.repo_; }

    // A connection for `user` as if it had just passed AUTH_PROOF.
    Link& Open(const std::string& user, const std::string& hwid, bool twoFactorPending = true) {
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0);
        server_.RegisterSocket(fds[0]);
        auto* link = new Link();
        link->conn.socket = fds[0];
        link->conn.self = server_.ChannelFor(fds[0]);
        link->conn.nick = user;
        link->conn.hwid = hwid;
        link->conn.twoFactorPending = twoFactorPending;
        link->conn.rateWindowStart = static_cast<time_t>(now);
        link->remote = fds[1];
        open_.push_back(link);
        return *link;
    }

    // Text lines the server sent on this link so far (waits briefly).
    std::vector<std::string> Lines(Link& link, int waitMs = 200) {
        std::vector<std::string> out;
        while (true) {
            pollfd p{link.remote, POLLIN, 0};
            if (poll(&p, 1, waitMs) <= 0) break;
            std::uint16_t type = 0;
            std::string payload;
            if (!RecvFrame(link.remote, type, payload, 1 << 20)) break;
            if (type == kFrameTypeText) out.push_back(payload);
            waitMs = 50;
        }
        return out;
    }
    static bool Has(const std::vector<std::string>& lines, const std::string& prefix, std::string* found = nullptr) {
        for (const auto& l : lines)
            if (l.rfind(prefix, 0) == 0) {
                if (found) *found = l;
                return true;
            }
        return false;
    }

    Flow AuthTotp(Link& l, const std::string& args) { return server_.OnAuthTotp(l.conn, args); }
    Flow Setup(Link& l) { return server_.OnTotpSetup(l.conn, ""); }
    Flow Confirm(Link& l, const std::string& code) { return server_.OnTotpConfirm(l.conn, code); }
    Flow Disable(Link& l, const std::string& args) { return server_.OnTotpDisable(l.conn, args); }
    bool AuthorizeDevice(const std::string& user, const std::string& pubB64, const std::string& code, bool& newDevice) {
        ChatServer::LoginResult result;
        const bool ok = server_.AuthorizeDevice(user, ChatServer::DeviceClaim{pubB64, code}, result);
        newDevice = result.newDevice;
        return ok;
    }
    bool AdminMustEnableTwoFactor(const std::string& user) { return server_.AdminMustEnableTwoFactor(user); }

private:
    static std::string TempPath(const std::string& suffix) {
        const char* tmp = std::getenv("TMPDIR");
        return std::string(tmp != nullptr && tmp[0] != '\0' ? tmp : "/tmp") + "/river_handler_test_" + RandomHex(8) + suffix;
    }
    void Close(Link& l) {
        if (l.conn.socket != kInvalidSocket) server_.UnregisterSocket(l.conn.socket);
        if (l.remote >= 0) close(l.remote);
        l.conn.socket = kInvalidSocket;
        l.remote = -1;
    }

    std::string dbPath_;
    std::string logPath_;
    ChatServer server_;
    std::vector<Link*> open_;
};

namespace {

using Peer = ChatServerTestPeer;
using river::totp::CodeAt;

int g_checks = 0;
#define CHECK(cond, what)                                                         \
    do {                                                                          \
        ++g_checks;                                                               \
        if (!(cond)) {                                                            \
            std::cerr << "FAIL: " << (what) << " (" #cond ") line " << __LINE__ << "\n"; \
            std::exit(1);                                                         \
        }                                                                         \
    } while (0)

constexpr long long kStep = 56666667;  // an arbitrary 30 s step
long long At(long long step, int second) { return step * 30 + second; }

std::string Enroll(Peer& t, const std::string& user, long long lastStep = 0) {
    const std::string secret = river::totp::NewSecret();
    CHECK(t.Repo().EnableTotp(user, secret, lastStep, {"aaaaabbbbb"}), "EnableTotp " + user);
    return secret;
}

void TestCodeWindowAndReplay() {
    Peer t;
    const std::string secret = Enroll(t, "ana");
    t.now = At(kStep, 15);
    {
        auto& l = t.Open("ana", "hw");
        CHECK(t.AuthTotp(l, CodeAt(secret, kStep)) == Peer::Flow::Continue && l.conn.authed, "current code accepted");
        const auto lines = t.Lines(l);
        CHECK(Peer::Has(lines, "RESUME:") && Peer::Has(lines, "SYSTEM: ACCESO CONCEDIDO."), "RESUME + ACCESO after the code");
    }
    {
        auto& l = t.Open("ana", "hw");
        t.AuthTotp(l, CodeAt(secret, kStep));
        CHECK(!l.conn.authed && Peer::Has(t.Lines(l), "SYSTEM: CODIGO 2FA INCORRECTO."), "same code twice (replay) refused");
    }
    {
        auto& l = t.Open("ana", "hw");
        t.AuthTotp(l, CodeAt(secret, kStep - 1));
        CHECK(!l.conn.authed, "older step than the last accepted one refused");
        t.AuthTotp(l, CodeAt(secret, kStep + 2));
        CHECK(!l.conn.authed, "two steps ahead refused");
        CHECK(t.AuthTotp(l, CodeAt(secret, kStep + 1)) == Peer::Flow::Continue && l.conn.authed,
              "one step ahead (client clock fast) accepted");
    }
}

void TestStepBoundaries() {
    Peer t;
    // Last second of a step: the next step's code is accepted...
    std::string secret = Enroll(t, "ben");
    t.now = At(kStep, 29);
    auto& a = t.Open("ben", "hw");
    t.AuthTotp(a, CodeAt(secret, kStep + 1));
    CHECK(a.conn.authed, "at second 29, the next step's code works");
    // ...and on the first second, the previous step's one.
    secret = Enroll(t, "cid");
    t.now = At(kStep, 0);
    auto& b = t.Open("cid", "hw");
    t.AuthTotp(b, CodeAt(secret, kStep - 1));
    CHECK(b.conn.authed, "at second 0, the previous step's code works");
}

void TestThreeWrongCodesClose() {
    Peer t;
    const std::string secret = Enroll(t, "dan");
    t.now = At(kStep, 10);
    auto& l = t.Open("dan", "hw");
    const std::string wrong = CodeAt(secret, kStep) == "000000" ? "111111" : "000000";
    CHECK(t.AuthTotp(l, wrong) == Peer::Flow::Continue, "1st wrong code");
    CHECK(t.AuthTotp(l, wrong) == Peer::Flow::Continue, "2nd wrong code");
    CHECK(t.AuthTotp(l, wrong) == Peer::Flow::Close, "3rd wrong code closes the connection");
}

void TestBackupAndResume() {
    Peer t;
    Enroll(t, "eva");
    t.now = At(kStep, 5);
    std::string resume;
    {
        auto& l = t.Open("eva", "hw-eva");
        t.AuthTotp(l, "backup:AAAAA-BBBBB");
        const auto lines = t.Lines(l);
        CHECK(l.conn.authed && Peer::Has(lines, "RESUME:", &resume), "backup code (any case, with dash) accepted");
        resume = resume.substr(7);
    }
    {
        auto& l = t.Open("eva", "hw-eva");
        t.AuthTotp(l, "backup:aaaaabbbbb");
        CHECK(!l.conn.authed, "backup code works only once");
    }
    {
        auto& l = t.Open("eva", "hw-other");
        t.AuthTotp(l, "resume:" + resume);
        CHECK(!l.conn.authed, "resume token bound to the HWID");
    }
    {
        auto& l = t.Open("eva", "hw-eva");
        t.AuthTotp(l, "resume:" + resume);
        CHECK(l.conn.authed, "resume token accepted on the same HWID");
        std::string fresh;
        CHECK(Peer::Has(t.Lines(l), "RESUME:", &fresh) && fresh.substr(7) != resume, "token rotated");
        resume = fresh.substr(7);
    }
    t.now += UserRepository::kResumeTokenTtlSeconds + 1;
    {
        auto& l = t.Open("eva", "hw-eva");
        t.AuthTotp(l, "resume:" + resume);
        CHECK(!l.conn.authed, "resume token expires after 12 h");
    }
}

void TestSetupConfirmDisableAcrossBoundary() {
    Peer t;
    auto& l = t.Open("fay", "hw", false);
    l.conn.authed = true;
    t.now = At(kStep, 29);
    t.Setup(l);
    std::string line, secret;
    CHECK(Peer::Has(t.Lines(l), "TOTP_SETUP:", &line) && river::totp::Base32Decode(line.substr(11), secret) &&
              secret.size() == river::totp::kSecretBytes,
          "TOTP_SETUP sends a 20-byte Base32 secret");
    t.Confirm(l, CodeAt(secret, kStep));
    const auto confirmed = t.Lines(l);
    CHECK(Peer::Has(confirmed, "TOTP_BACKUP:") && Peer::Has(confirmed, "SYSTEM: 2FA ACTIVADA."), "confirm enables 2FA");
    CHECK(t.Repo().HasTotp("fay"), "secret stored and readable");
    t.now = At(kStep + 1, 0);
    t.Disable(l, CodeAt(secret, kStep));
    CHECK(Peer::Has(t.Lines(l), "SYSTEM: CODIGO 2FA INCORRECTO.") && t.Repo().HasTotp("fay"),
          "/2fa off cannot reuse the confirmation code");
    t.Disable(l, CodeAt(secret, kStep + 1));
    CHECK(Peer::Has(t.Lines(l), "SYSTEM: 2FA DESACTIVADA.") && !t.Repo().HasTotp("fay"),
          "/2fa off with the next step's code, right after the boundary");
}

void TestDevicePolicy() {
    Peer t;
    river::device::DeviceKey a, b, c;
    river::device::Generate(a);
    river::device::Generate(b);
    river::device::Generate(c);
    const std::string pa = river::base64::EncodeString(a.pub32);
    const std::string pb = river::base64::EncodeString(b.pub32);
    const std::string pc = river::base64::EncodeString(c.pub32);
    t.now = At(kStep, 0);
    bool fresh = false;
    CHECK(t.AuthorizeDevice("gus", "", "", fresh), "old client allowed while the account has no device");
    CHECK(t.AuthorizeDevice("gus", pa, "", fresh) && fresh, "first device enrolled automatically");
    CHECK(t.AuthorizeDevice("gus", pa, "", fresh) && !fresh, "known device accepted");
    CHECK(!t.AuthorizeDevice("gus", "", "", fresh), "old client refused once the account has a device");
    CHECK(!t.AuthorizeDevice("gus", pb, "", fresh), "unknown device refused");
    CHECK(t.Repo().IssueEnrollment("gus", "codecode12"), "enrollment code issued");
    CHECK(!t.AuthorizeDevice("gus", pb, "wrong-code1", fresh), "wrong enrollment code refused");
    CHECK(t.AuthorizeDevice("gus", pb, "CODEC-ODE12", fresh) && fresh, "new device with the code (normalized) enrolled");
    CHECK(!t.AuthorizeDevice("gus", pc, "codecode12", fresh), "enrollment code works only once");
    CHECK(t.Repo().IssueEnrollment("gus", "expiring12"), "second code issued");
    t.now += UserRepository::kEnrollmentTtlSeconds + 1;
    CHECK(!t.AuthorizeDevice("gus", pc, "expiring12", fresh), "enrollment code expires after 7 days");
}

// Rotating THE_RIVER_AES_KEY makes stored TOTP secrets unreadable. 2FA must
// fail closed: still required, codes refused, backup codes still work.
void TestTwoFactorFailsClosedAfterKeyRotation() {
    Peer t;
    const std::string secret = Enroll(t, "hal");
    setenv("THE_RIVER_AES_KEY", "a-different-rotated-key-with-plenty-of-entropy-7", 1);
    CHECK(t.Repo().HasTotp("hal"), "2FA still on although the secret cannot be opened");
    t.now = At(kStep, 10);
    auto& l = t.Open("hal", "hw");
    t.AuthTotp(l, CodeAt(secret, kStep));
    CHECK(!l.conn.authed, "a code cannot be verified with an unreadable secret: refused, not skipped");
    t.AuthTotp(l, "backup:aaaaabbbbb");
    CHECK(l.conn.authed, "backup codes (stored as hashes) still let the user in");
    setenv("THE_RIVER_AES_KEY", "handler-test-key-with-plenty-of-entropy-42", 1);
}

void TestAdminPolicy() {
    Peer t;
    unsetenv("THE_RIVER_ADMIN_2FA");
    CHECK(t.AdminMustEnableTwoFactor("admin"), "admin without 2FA must enable it");
    setenv("THE_RIVER_ADMIN_2FA", "optional", 1);
    CHECK(!t.AdminMustEnableTwoFactor("admin"), "THE_RIVER_ADMIN_2FA=optional lifts the requirement");
    unsetenv("THE_RIVER_ADMIN_2FA");
    Enroll(t, "admin");
    CHECK(!t.AdminMustEnableTwoFactor("admin"), "admin with 2FA can run commands");
}

}  // namespace

int main() {
    setenv("THE_RIVER_AES_KEY", "handler-test-key-with-plenty-of-entropy-42", 1);
    setenv("THE_RIVER_ADMIN_USER", "admin", 1);
    setenv("THE_RIVER_ADMIN_BOOTSTRAP_PASSWORD", "admin-bootstrap-key", 1);
    TestCodeWindowAndReplay();
    TestStepBoundaries();
    TestThreeWrongCodesClose();
    TestBackupAndResume();
    TestSetupConfirmDisableAcrossBoundary();
    TestDevicePolicy();
    TestAdminPolicy();
    TestTwoFactorFailsClosedAfterKeyRotation();
    std::cout << "server handler tests passed (" << g_checks << " checks)\n";
    return 0;
}
