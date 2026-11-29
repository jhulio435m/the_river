#include "common/totp.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace river::totp {

namespace {

constexpr char kBase32Alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
// No 0/o, 1/l/i: codes are typed by hand from a printout.
constexpr char kBackupAlphabet[] = "abcdefghjkmnpqrstuvwxyz23456789";

std::string RandomBytes(std::size_t n) {
    std::string out(n, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&out[0]), static_cast<int>(n)) != 1) return "";
    return out;
}

std::string PercentEncode(const std::string& value) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : value) {
        const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                                c == '-' || c == '.' || c == '_' || c == '~';
        if (unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(hex[c >> 4]);
            out.push_back(hex[c & 0x0f]);
        }
    }
    return out;
}

}  // namespace

std::string Base32Encode(const std::string& data) {
    std::string out;
    unsigned int buffer = 0;
    int bits = 0;
    for (unsigned char c : data) {
        buffer = (buffer << 8) | c;
        bits += 8;
        while (bits >= 5) {
            out.push_back(kBase32Alphabet[(buffer >> (bits - 5)) & 0x1f]);
            bits -= 5;
        }
    }
    if (bits > 0) out.push_back(kBase32Alphabet[(buffer << (5 - bits)) & 0x1f]);
    return out;
}

bool Base32Decode(const std::string& text, std::string& out) {
    out.clear();
    unsigned int buffer = 0;
    int bits = 0;
    for (char raw : text) {
        if (raw == ' ' || raw == '=') continue;
        const char c = (raw >= 'a' && raw <= 'z') ? static_cast<char>(raw - 'a' + 'A') : raw;
        int value = -1;
        if (c >= 'A' && c <= 'Z') value = c - 'A';
        else if (c >= '2' && c <= '7') value = c - '2' + 26;
        if (value < 0) return false;
        buffer = (buffer << 5) | static_cast<unsigned int>(value);
        bits += 5;
        if (bits >= 8) {
            out.push_back(static_cast<char>((buffer >> (bits - 8)) & 0xff));
            bits -= 8;
        }
    }
    return true;
}

std::string NewSecret() {
    return RandomBytes(kSecretBytes);
}

std::int64_t StepAt(std::int64_t unixTime) {
    return unixTime < 0 ? 0 : unixTime / kPeriodSeconds;
}

std::string CodeAt(const std::string& secret, std::int64_t step, int digits) {
    if (secret.empty() || step < 0 || digits < 6 || digits > 8) return "";
    unsigned char counter[8];
    std::uint64_t value = static_cast<std::uint64_t>(step);
    for (int i = 7; i >= 0; --i) {
        counter[i] = static_cast<unsigned char>(value & 0xff);
        value >>= 8;
    }
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int macLen = 0;
    if (HMAC(EVP_sha1(), secret.data(), static_cast<int>(secret.size()), counter, sizeof(counter), mac, &macLen) ==
            nullptr ||
        macLen < 20) {
        return "";
    }
    // RFC 4226 dynamic truncation.
    const int offset = mac[macLen - 1] & 0x0f;
    const std::uint32_t binary = (static_cast<std::uint32_t>(mac[offset] & 0x7f) << 24) |
                                 (static_cast<std::uint32_t>(mac[offset + 1]) << 16) |
                                 (static_cast<std::uint32_t>(mac[offset + 2]) << 8) |
                                 static_cast<std::uint32_t>(mac[offset + 3]);
    std::uint32_t modulus = 1;
    for (int i = 0; i < digits; ++i) modulus *= 10;
    std::string code = std::to_string(binary % modulus);
    if (code.size() < static_cast<std::size_t>(digits)) code.insert(0, static_cast<std::size_t>(digits) - code.size(), '0');
    return code;
}

bool Verify(const std::string& secret,
            const std::string& code,
            std::int64_t unixTime,
            std::int64_t lastAcceptedStep,
            std::int64_t& acceptedStep) {
    if (code.size() != static_cast<std::size_t>(kDigits)) return false;
    for (char c : code)
        if (c < '0' || c > '9') return false;
    const std::int64_t now = StepAt(unixTime);
    bool matched = false;
    std::int64_t matchedStep = 0;
    // Every candidate is computed and compared, so timing does not reveal
    // which step (if any) matched.
    for (std::int64_t step = now - kWindowSteps; step <= now + kWindowSteps; ++step) {
        if (step < 0) continue;
        const std::string expected = CodeAt(secret, step);
        const bool equal = expected.size() == code.size() &&
                           CRYPTO_memcmp(expected.data(), code.data(), code.size()) == 0;
        if (equal && step > lastAcceptedStep && !matched) {
            matched = true;
            matchedStep = step;
        }
    }
    if (matched) acceptedStep = matchedStep;
    return matched;
}

std::string ProvisioningUri(const std::string& issuer, const std::string& account, const std::string& secretBase32) {
    return "otpauth://totp/" + PercentEncode(issuer) + ":" + PercentEncode(account) + "?secret=" + secretBase32 +
           "&issuer=" + PercentEncode(issuer) + "&digits=" + std::to_string(kDigits) +
           "&period=" + std::to_string(kPeriodSeconds);
}

std::string NewBackupCode() {
    const std::string random = RandomBytes(10);
    if (random.empty()) return "";
    std::string code;
    for (std::size_t i = 0; i < random.size(); ++i) {
        if (i == 5) code.push_back('-');
        // 31 symbols: the modulo bias (256 % 31 = 8) is negligible for 50-bit codes.
        code.push_back(kBackupAlphabet[static_cast<unsigned char>(random[i]) % (sizeof(kBackupAlphabet) - 1)]);
    }
    return code;
}

std::string NormalizeBackupCode(const std::string& code) {
    std::string out;
    for (char c : code) {
        if (c == '-' || c == ' ') continue;
        out.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c);
    }
    return out;
}

}  // namespace river::totp
