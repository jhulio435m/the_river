#pragma once

// Time-based one-time passwords (RFC 6238, HMAC-SHA1, 6 digits, 30 s steps)
// as produced by Aegis, 2FAS, Google Authenticator, Authy and the like, plus
// the Base32 (RFC 4648) used to share the secret in otpauth:// QR codes.

#include <cstdint>
#include <string>

namespace river::totp {

constexpr int kDigits = 6;
constexpr int kPeriodSeconds = 30;
constexpr std::size_t kSecretBytes = 20;  // 160-bit secret (RFC 4226 recommendation)
// Accepted clock skew, in steps on each side of the current one.
constexpr int kWindowSteps = 1;

// RFC 4648 Base32, upper case, no padding.
std::string Base32Encode(const std::string& data);
// Accepts upper/lower case, ignores spaces and '=' padding. False on other characters.
bool Base32Decode(const std::string& text, std::string& out);

// 20 random bytes, or "" if the system RNG fails.
std::string NewSecret();

// Step number for a Unix time (floor(t / 30)).
std::int64_t StepAt(std::int64_t unixTime);
// Zero-padded decimal code for `step`, or "" on error.
std::string CodeAt(const std::string& secret, std::int64_t step, int digits = kDigits);

// Checks a 6-digit `code` against the steps within kWindowSteps of `unixTime`
// that are strictly greater than `lastAcceptedStep` (replay protection). On
// success `acceptedStep` receives the matching step. Constant-time compare.
bool Verify(const std::string& secret,
            const std::string& code,
            std::int64_t unixTime,
            std::int64_t lastAcceptedStep,
            std::int64_t& acceptedStep);

// otpauth://totp/<issuer>:<account>?secret=<base32>&issuer=<issuer>&digits=6&period=30
std::string ProvisioningUri(const std::string& issuer, const std::string& account, const std::string& secretBase32);

// One-time backup code: 10 characters from an unambiguous alphabet, shown as
// "xxxxx-xxxxx". NormalizeBackupCode lower-cases it and strips '-' and spaces.
std::string NewBackupCode();
std::string NormalizeBackupCode(const std::string& code);

}  // namespace river::totp
