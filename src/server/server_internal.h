#pragma once

// Internal to the server implementation (chat_server.cpp, server_session.cpp
// and handlers/*.cpp): protocol limits and small helpers they share. Not a
// public header.

#include <cstddef>
#include <cstdio>
#include <ctime>
#include <string>

#include "common/e2e_crypto.h"

namespace river::server_detail {

inline constexpr std::size_t kMaxLineBytes = 65536;
inline constexpr std::size_t kMaxChatPayloadBytes = 8192;
inline constexpr std::size_t kMaxAttachmentControlBytes = 16384;
// PROTOCOL_V2.md 4.2/4.3: PM2/PMX envelopes (decoded) and chunk envelopes.
inline constexpr std::size_t kMaxPrivateEnvelopeBytes = 16u * 1024u;
inline constexpr std::size_t kMaxChunkEnvelopeBytes = 64u * 1024u + river::e2e::kEnvelopeOverhead;
inline constexpr std::size_t kMaxAttachmentBytes = 12u * 1024u * 1024u;
inline constexpr std::size_t kMaxAttachmentIdChars = 80;
inline constexpr std::size_t kMaxAttachmentNameBytes = 1024;
inline constexpr std::size_t kMaxAttachmentMimeBytes = 255;
inline constexpr std::size_t kMaxHwidChars = 128;
inline constexpr std::size_t kClientNonceHexChars = 32;
inline constexpr std::size_t kServerNonceBytes = 16;  // 32 hex chars appended to the client nonce
inline constexpr const char* kObsoleteClientNotice = "SYSTEM: CLIENTE OBSOLETO. Actualiza al protocolo 2.";
inline constexpr int kLoginChallengeTtlSeconds = 60;
inline constexpr int kMaxLinesPerMinute = 120;
inline constexpr int kMaxMessagesPerMinute = 60;
inline constexpr int kMaxAttachmentsPerMinute = 12;
// Each binary chunk carries up to 32 KiB, so a 12 MiB file needs ~384 frames.
// Chunks have their own budget so large files are not rejected by the offer limit.
inline constexpr int kMaxAttachmentChunksPerMinute = 1200;
inline constexpr int kMaxConcurrentConnections = 256;
// Connections that have not reached AUTH_OK yet. When this many are open (or
// the total cap is reached) a new connection evicts the oldest pre-auth one,
// so pre-auth floods cannot lock out real logins or authenticated users.
inline constexpr int kMaxUnauthenticatedConnections = 64;
// Hard deadline to reach AUTH_OK, and to send [CHANGE2] after a first-login
// AUTH_OK. Enforced from the heartbeat thread (1 s granularity).
inline constexpr int kPreAuthDeadlineSeconds = 30;
inline constexpr int kFirstLoginDeadlineSeconds = 600;
// Time to type the 6-digit code after AUTH_OK.
inline constexpr int kTwoFactorDeadlineSeconds = 120;
// Lines a connection may send before AUTH_OK (total, not per minute).
inline constexpr int kMaxPreAuthLines = 20;
// Failed AUTH_PROOFs per connection before the server closes it.
inline constexpr int kMaxFailedProofsPerConnection = 3;
// Failure throttle: after kUserFailuresBeforeDelay failed proofs for one
// username inside kUserFailureWindowSeconds, every further *failed* answer for
// that username is delayed; the same happens server-wide when more than
// kGlobalFailuresBeforeDelay proofs fail in one minute. A valid proof is
// never delayed or refused because of earlier failures.
inline constexpr int kUserFailureWindowSeconds = 900;
inline constexpr int kUserFailuresBeforeDelay = 5;
inline constexpr int kGlobalFailuresBeforeDelay = 60;
inline constexpr int kFailureDelayStepMillis = 1000;
inline constexpr int kFailureDelayMaxMillis = 5000;
inline constexpr std::size_t kMaxFailureEntries = 4096;
// [KEY_GET] has its own budget (names per minute) and is not counted in the
// line budget; one line may ask for up to kMaxKeyGetBatch names.
inline constexpr int kMaxKeyLookupsPerMinute = 600;
inline constexpr std::size_t kMaxKeyGetBatch = 50;
// Every frame of any type counts here; above it the connection is closed.
inline constexpr int kMaxFramesPerMinute = 2400;
inline constexpr int kSocketRecvTimeoutSeconds = 120;
inline constexpr int kSocketSendTimeoutSeconds = 30;
// Outbound queue bounds per client (attachment relays carry ~32 KiB chunks).
inline constexpr std::size_t kMaxQueuedBytes = 16u * 1024u * 1024u;
inline constexpr std::size_t kMaxQueuedFrames = 2000;
// How long UnregisterSocket lets the writer flush before cutting the stream.
inline constexpr int kUnregisterDrainMillis = 2000;
// Graceful shutdown: wait for handlers after the notice, then force.
inline constexpr int kShutdownGraceMillis = 3000;
inline constexpr int kShutdownForceMillis = 2000;

inline std::string FormatTimestamp(time_t value) {
    if (value <= 0) return "-";
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", std::localtime(&value));
    return ts;
}

inline std::string FormatDuration(time_t seconds) {
    if (seconds < 0) seconds = 0;
    const long long h = static_cast<long long>(seconds) / 3600;
    const long long m = (static_cast<long long>(seconds) % 3600) / 60;
    const long long sec = static_cast<long long>(seconds) % 60;
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%lldh %02lldm %02llds", h, m, sec);
    return buf;
}

inline std::string ToLowerAscii(std::string value) {
    for (char& c : value)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return value;
}

}  // namespace river::server_detail
