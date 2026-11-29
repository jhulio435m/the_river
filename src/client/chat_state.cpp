#include "client/chat_state.h"

#include <algorithm>
#include <ctime>
#include <sstream>

#include "client/attachment_utils.h"

namespace {

constexpr std::size_t kMaxChatLogEntries = 1000;

}  // namespace

ChatState::ChatState() = default;

ConnState ChatState::GetConnectionState() const {
    return static_cast<ConnState>(connStateRaw_.load());
}

void ChatState::SetConnectionState(ConnState state) {
    connStateRaw_.store(static_cast<int>(state));
}

bool ChatState::IsAuthenticated() const {
    return authenticated_.load();
}

void ChatState::SetAuthenticated(bool value) {
    authenticated_.store(value);
}

bool ChatState::MustChangeCredentials() const {
    return mustChangeCredentials_.load();
}

void ChatState::SetMustChangeCredentials(bool value) {
    mustChangeCredentials_.store(value);
}

bool ChatState::IsAuthActionPending() const {
    return authActionPending_.load();
}

void ChatState::SetAuthActionPending(bool value) {
    authActionPending_.store(value);
}

bool ChatState::IsCredentialChangePending() const {
    return credentialChangePending_.load();
}

void ChatState::SetCredentialChangePending(bool value) {
    credentialChangePending_.store(value);
}

bool ChatState::NeedsEnrollmentCode() const {
    return needsEnrollmentCode_.load();
}

void ChatState::SetNeedsEnrollmentCode(bool value) {
    needsEnrollmentCode_.store(value);
}

std::string ChatState::StatusDetail() const {
    return StatusDetail(true);
}

std::string ChatState::StatusDetail(bool spanish) const {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    return statusDetail_.For(spanish);
}

void ChatState::SetStatusDetail(const UiText& value) {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    statusDetail_ = value;
}

std::string ChatState::LastError() const {
    return LastError(true);
}

std::string ChatState::LastError(bool spanish) const {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    return lastError_.For(spanish);
}

void ChatState::SetLastError(const UiText& value) {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    lastError_ = value;
}

void ChatState::ClearLastError() {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    lastError_.clear();
}

std::string ChatState::CurrentIdentity() const {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    return currentIdentity_;
}

void ChatState::SetCurrentIdentity(const std::string& user) {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    currentIdentity_ = user;
}

std::string ChatState::LastPrivatePeer() const {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    return lastPrivatePeer_;
}

void ChatState::SetLastPrivatePeer(const std::string& user) {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    lastPrivatePeer_ = user;
}

bool ChatState::ConsumeNewMessageFlag() {
    return newMessage_.exchange(false);
}

void ChatState::MarkNewMessage() {
    newMessage_.store(true);
}

std::string ChatState::GetTimestamp() const {
    return FormatTimestamp(0);
}

std::string ChatState::FormatTimestamp(long long unixTs) {
    time_t value = unixTs > 0 ? static_cast<time_t>(unixTs) : time(nullptr);
    struct tm t {};
#ifdef _WIN32
    localtime_s(&t, &value);
#else
    localtime_r(&value, &t);
#endif
    char buf[20];
    strftime(buf, sizeof(buf), "%H:%M", &t);
    return buf;
}

void ChatState::PushLogLocked(const LogEntry& entry) {
    chatLogs_.push_back(entry);
    if (chatLogs_.size() > kMaxChatLogEntries) chatLogs_.pop_front();
}

void ChatState::AddIncomingWireMessage(const std::string& rawMsg) {
    std::string msg = rawMsg;
    msg.erase(std::remove(msg.begin(), msg.end(), '\r'), msg.end());
    msg.erase(std::remove(msg.begin(), msg.end(), '\n'), msg.end());

    if (msg.rfind("[USERS]:", 0) == 0 || msg.rfind("[[USERS]]:", 0) == 0) {
        size_t startPos = (msg[0] == '[') ? (msg[1] == '[' ? 9 : 8) : 8;
        std::lock_guard<std::mutex> usersLock(usersMutex_);
        activeUsers_.clear();
        std::stringstream ss(msg.substr(startPos));
        std::string name;
        while (std::getline(ss, name, ',')) {
            name.erase(0, name.find_first_not_of(" "));
            name.erase(name.find_last_not_of(" ") + 1);
            if (!name.empty()) activeUsers_.push_back(name);
        }
        return;
    }

    std::lock_guard<std::mutex> chatLock(chatMutex_);
    PushLogLocked({GetTimestamp(), "SYSTEM", msg, true, false});
}

bool ChatState::AddRoomMessage(const std::string& user,
                               const std::string& text,
                               long long unixTs,
                               bool fromHistory,
                               const std::string& currentUser) {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    if (fromHistory && unixTs > 0 && unixTs <= clearedThroughTs_) return false;  // cleared by /clear
    if (fromHistory && unixTs > 0) {
        for (const auto& entry : chatLogs_) {
            if (!entry.isSystem && !entry.isAttachment && !entry.isPM &&
                entry.unixTs == unixTs && entry.user == user && entry.text == text) {
                return false;
            }
        }
    }
    LogEntry entry{FormatTimestamp(unixTs), user, text, false, false};
    entry.unixTs = unixTs;
    entry.isHistory = fromHistory;
    PushLogLocked(entry);
    if (!fromHistory && user != currentUser) MarkNewMessage();
    return true;
}

void ChatState::AddIncomingPrivateMessage(const std::string& user,
                                          const std::string& text,
                                          long long unixTs,
                                          const std::string& currentUser) {
    {
        std::lock_guard<std::mutex> lock(uiStateMutex_);
        if (user != currentUser) lastPrivatePeer_ = user;
    }
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    LogEntry entry{FormatTimestamp(unixTs), user, "[PM] " + text, false, true};
    entry.unixTs = unixTs;
    PushLogLocked(entry);
    if (user != currentUser) MarkNewMessage();
}

void ChatState::AddSystemLog(const std::string& message) {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    PushLogLocked({GetTimestamp(), "SYSTEM", message, true, false});
}

void ChatState::AddOutgoingChat(const std::string& user, const std::string& message) {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    PushLogLocked({GetTimestamp(), user, message, false, false});
}

void ChatState::AddOutgoingPrivateMessage(const std::string& user, const std::string& target, const std::string& message) {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    PushLogLocked({GetTimestamp(), user, "[PM->" + target + "] " + message, false, true});
}

void ChatState::AddAttachmentOffer(const std::string& user, const AttachmentPayload& attachment) {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    for (auto& entry : chatLogs_) {
        if (entry.isAttachment && entry.user == user && entry.attachment.id == attachment.id) {
            entry.attachment = attachment;
            entry.text = "[" + AttachmentKindToLabel(attachment.kind) + "] " + attachment.displayName;
            return;
        }
    }

    PushLogLocked({GetTimestamp(),
                   user,
                   "[" + AttachmentKindToLabel(attachment.kind) + "] " + attachment.displayName,
                   false,
                   false,
                   true,
                   attachment});
    if (user != CurrentIdentity()) MarkNewMessage();
}

bool ChatState::FindAttachment(const std::string& user, const std::string& attachmentId, AttachmentPayload& attachment) const {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    for (auto it = chatLogs_.rbegin(); it != chatLogs_.rend(); ++it) {
        if (it->isAttachment && it->user == user && it->attachment.id == attachmentId) {
            attachment = it->attachment;
            return true;
        }
    }
    return false;
}

bool ChatState::UpdateAttachmentState(const std::string& user,
                                      const std::string& attachmentId,
                                      AttachmentTransferState state,
                                      const std::string& localPath) {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    for (auto it = chatLogs_.rbegin(); it != chatLogs_.rend(); ++it) {
        if (it->isAttachment && it->user == user && it->attachment.id == attachmentId) {
            it->attachment.state = state;
            if (!localPath.empty()) it->attachment.localPath = localPath;
            return true;
        }
    }
    return false;
}

void ChatState::FailRequestedAttachments() {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    for (auto& entry : chatLogs_) {
        if (entry.isAttachment && entry.attachment.state == AttachmentTransferState::Requested)
            entry.attachment.state = AttachmentTransferState::Failed;
    }
}

void ChatState::ClearLogs() {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    chatLogs_.clear();
    clearedThroughTs_ = static_cast<long long>(std::time(nullptr));
}

std::vector<LogEntry> ChatState::SnapshotLogs() const {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    return std::vector<LogEntry>(chatLogs_.begin(), chatLogs_.end());
}

std::vector<std::string> ChatState::SnapshotActiveUsers() const {
    std::lock_guard<std::mutex> usersLock(usersMutex_);
    return activeUsers_;
}

int ChatState::ActiveUserCount() const {
    std::lock_guard<std::mutex> usersLock(usersMutex_);
    return static_cast<int>(activeUsers_.size());
}

TwoFactorSetup ChatState::GetTwoFactorSetup() const {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    return twoFactorSetup_;
}

void ChatState::SetTwoFactorSetup(const TwoFactorSetup& setup) {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    twoFactorSetup_ = setup;
}

void ChatState::ClearTwoFactorSetup() {
    std::lock_guard<std::mutex> lock(uiStateMutex_);
    twoFactorSetup_ = TwoFactorSetup{};
}

long long ChatState::ClearedThrough() const {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    return clearedThroughTs_;
}

void ChatState::SetClearedThrough(long long ts) {
    std::lock_guard<std::mutex> chatLock(chatMutex_);
    clearedThroughTs_ = ts;
}
