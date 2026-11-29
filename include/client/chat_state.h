#pragma once

#include <atomic>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "client/attachment_types.h"
#include "client/chat_types.h"

class ChatState {
public:
    ChatState();

    ConnState GetConnectionState() const;
    void SetConnectionState(ConnState state);

    bool IsAuthenticated() const;
    void SetAuthenticated(bool value);

    bool MustChangeCredentials() const;
    void SetMustChangeCredentials(bool value);

    bool IsAuthActionPending() const;
    void SetAuthActionPending(bool value);

    bool IsCredentialChangePending() const;
    void SetCredentialChangePending(bool value);

    // The server refused this device: the login screen asks for an enrollment code.
    bool NeedsEnrollmentCode() const;
    void SetNeedsEnrollmentCode(bool value);

    // Without a language: the Spanish text (the protocol/feed language).
    std::string StatusDetail() const;
    std::string StatusDetail(bool spanish) const;
    void SetStatusDetail(const UiText& value);

    std::string LastError() const;
    std::string LastError(bool spanish) const;
    void SetLastError(const UiText& value);
    void ClearLastError();
    std::string CurrentIdentity() const;
    void SetCurrentIdentity(const std::string& user);
    std::string LastPrivatePeer() const;
    void SetLastPrivatePeer(const std::string& user);

    bool ConsumeNewMessageFlag();
    void MarkNewMessage();

    // Lines the client does not parse itself: [USERS] lists and server notices.
    void AddIncomingWireMessage(const std::string& rawMsg);
    // Room message (MSG / HIST). History entries already in the feed (same user,
    // timestamp and text, e.g. after a reconnect) are skipped; returns false then.
    bool AddRoomMessage(const std::string& user,
                        const std::string& text,
                        long long unixTs,
                        bool fromHistory,
                        const std::string& currentUser);
    void AddIncomingPrivateMessage(const std::string& user,
                                   const std::string& text,
                                   long long unixTs,
                                   const std::string& currentUser);
    void AddSystemLog(const std::string& message);
    void AddOutgoingChat(const std::string& user, const std::string& message);
    void AddOutgoingPrivateMessage(const std::string& user, const std::string& target, const std::string& message);
    void AddAttachmentOffer(const std::string& user, const AttachmentPayload& attachment);
    bool FindAttachment(const std::string& user, const std::string& attachmentId, AttachmentPayload& attachment) const;
    bool UpdateAttachmentState(const std::string& user,
                               const std::string& attachmentId,
                               AttachmentTransferState state,
                               const std::string& localPath = "");
    // Marks every attachment still waiting for data as failed (e.g. after the link drops).
    void FailRequestedAttachments();
    void ClearLogs();
    // Last /clear (Unix time): room history up to it is not shown again.
    long long ClearedThrough() const;
    void SetClearedThrough(long long ts);

    std::vector<LogEntry> SnapshotLogs() const;
    std::vector<std::string> SnapshotActiveUsers() const;
    int ActiveUserCount() const;

    TwoFactorSetup GetTwoFactorSetup() const;
    void SetTwoFactorSetup(const TwoFactorSetup& setup);
    void ClearTwoFactorSetup();

private:
    std::string GetTimestamp() const;
    static std::string FormatTimestamp(long long unixTs);
    void PushLogLocked(const LogEntry& entry);

    std::atomic<int> connStateRaw_{0};
    std::atomic<bool> authenticated_{false};
    std::atomic<bool> mustChangeCredentials_{false};
    std::atomic<bool> authActionPending_{false};
    std::atomic<bool> credentialChangePending_{false};
    std::atomic<bool> needsEnrollmentCode_{false};
    std::atomic<bool> newMessage_{false};

    mutable std::mutex uiStateMutex_;
    UiText statusDetail_;
    UiText lastError_;
    std::string currentIdentity_;
    std::string lastPrivatePeer_;
    TwoFactorSetup twoFactorSetup_;

    mutable std::mutex chatMutex_;
    std::deque<LogEntry> chatLogs_;
    // /clear: room history older than this is not shown again when the server
    // replays it (persisted by the UI in river_client.cfg).
    long long clearedThroughTs_ = 0;

    mutable std::mutex usersMutex_;
    std::vector<std::string> activeUsers_;
};
