#pragma once

// Protocol v2 messages (PROTOCOL_V2.md): line prefixes and the structural
// parse/build of each client -> server command and of attachment chunk
// frames. Parsers only check shape (field count, binary layout); semantic
// validation (lengths, allowed values, nonces) stays with the handler that
// owns the policy.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace river::protocol {

// ---- Client -> server line prefixes -----------------------------------------
inline constexpr const char kAuthStart[] = "[AUTH_START]:";
inline constexpr const char kAuthProof[] = "[AUTH_PROOF]:";
inline constexpr const char kChange2[] = "[CHANGE2]:";
inline constexpr const char kKeySet[] = "[KEY_SET]:";
inline constexpr const char kKeyGet[] = "[KEY_GET]:";
inline constexpr const char kMsg[] = "[MSG]:";
inline constexpr const char kPm2[] = "[PM2]:";  // E2E PM, queued if the target is offline
inline constexpr const char kPmx[] = "[PMX]:";  // E2E control, never queued
inline constexpr const char kAttach2[] = "[ATTACH2]:";
// Two-factor authentication (TOTP, PROTOCOL_V2.md "Two-factor authentication").
inline constexpr const char kAuthTotp[] = "[AUTH_TOTP]:";        // during kPhaseTwoFactor
inline constexpr const char kTotpSetup[] = "[TOTP_SETUP]";        // exact line, no args
inline constexpr const char kTotpConfirm[] = "[TOTP_CONFIRM]:";
inline constexpr const char kTotpDisable[] = "[TOTP_DISABLE]:";
inline constexpr const char kLogout[] = "[LOGOUT]";               // exact line: revokes resume tokens
// v1 handshake prefixes: answered with CLIENTE OBSOLETO.
inline constexpr const char kLegacyLoginInit[] = "[LOGIN_INIT]:";
inline constexpr const char kLegacyLoginProof[] = "[LOGIN_PROOF]:";
inline constexpr const char kLegacyChange[] = "[CHANGE]:";

// [AUTH_START]:<version>:<user>:<hwid>:<clientNonceHex>
struct AuthStart {
    std::string version;
    std::string user;
    std::string hwid;
    std::string clientNonce;
};
bool ParseAuthStart(const std::string& args, AuthStart& out);

// [AUTH_PROOF]:<user>:<hwid>:<combinedNonce>:<proofB64>[:<devicePubB64>:<deviceSigB64>[:<enrollCode>]]
// The device fields are absent for pre-device-key clients.
struct AuthProof {
    std::string user;
    std::string hwid;
    std::string combinedNonce;
    std::string proofB64;
    std::string devicePubB64;
    std::string deviceSigB64;
    std::string enrollCode;  // one-time code from /newdevice, for a new device
};
bool ParseAuthProof(const std::string& args, AuthProof& out);

// [CHANGE2]:<newUser>:<saltHex>:<iterations>:<storedKeyHex>:<serverKeyHex>
struct Change2 {
    std::string newUser;
    std::string saltHex;
    std::string iterations;
    std::string storedKeyHex;
    std::string serverKeyHex;
};
bool ParseChange2(const std::string& args, Change2& out);

// [PM2]/[PMX]:<target>:<envelopeB64>
struct PrivateEnvelope {
    std::string target;
    std::string envelopeB64;
};
bool ParsePrivateEnvelope(const std::string& args, PrivateEnvelope& out);

// [ATTACH2]:<id>:<kind>:<nameB64>:<mimeB64>:<size>
struct AttachOffer {
    std::string id;
    std::string kind;  // "image" | "video" | "file"
    std::string nameB64;
    std::string mimeB64;
    std::string size;
};
bool ParseAttachOffer(const std::string& args, AttachOffer& out);

// [AUTH_TOTP]:<6 digits> | backup:<code> | resume:<token>
struct AuthTotp {
    enum class Kind { Code, Backup, Resume } kind = Kind::Code;
    std::string value;
};
bool ParseAuthTotp(const std::string& args, AuthTotp& out);

// [KEY_GET]:<u1>[,<u2>...]: at most `maxNames` names, in request order
// (empty names are kept; the caller skips them).
std::vector<std::string> ParseKeyGetNames(const std::string& args, std::size_t maxNames);

// ---- Attachment chunk frames (kFrameTypeAttachmentChunk) --------------------
// u16-sized peer name (target when sent, sender when relayed), u16-sized
// attachment id, u32 index, u32 total, then the E2E chunk envelope.
struct ChunkFrame {
    std::string peer;
    std::string attachmentId;
    std::uint32_t index = 0;
    std::uint32_t total = 0;
    std::string envelope;
};
std::string BuildChunkFrame(const ChunkFrame& frame);
// False on a truncated header or an empty envelope.
bool ParseChunkFrame(const std::string& payload, ChunkFrame& out);

}  // namespace river::protocol
