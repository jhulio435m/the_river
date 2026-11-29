#include "common/device_key.h"

#include <filesystem>
#include <system_error>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include "common/base64.h"
#include "common/e2e_crypto.h"

namespace river::device {

namespace {

constexpr char kFileMagic[] = "river-device-v1";

struct Pkey {
    EVP_PKEY* p = nullptr;
    ~Pkey() { EVP_PKEY_free(p); }
};

struct MdCtx {
    EVP_MD_CTX* p = EVP_MD_CTX_new();
    ~MdCtx() { EVP_MD_CTX_free(p); }
};

const unsigned char* U(const std::string& s) { return reinterpret_cast<const unsigned char*>(s.data()); }

bool PublicFromSeed(const std::string& seed32, std::string& pub32) {
    if (seed32.size() != 32) return false;
    Pkey key;
    key.p = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, U(seed32), seed32.size());
    if (key.p == nullptr) return false;
    std::size_t len = kPublicKeyBytes;
    pub32.assign(kPublicKeyBytes, '\0');
    return EVP_PKEY_get_raw_public_key(key.p, reinterpret_cast<unsigned char*>(&pub32[0]), &len) == 1 &&
           len == kPublicKeyBytes;
}

void Wipe(std::string& s) {
    volatile char* p = s.empty() ? nullptr : &s[0];
    for (std::size_t i = 0; i < s.size(); ++i) p[i] = 0;
    s.clear();
}

}  // namespace

bool Generate(DeviceKey& out) {
    std::string seed(32, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&seed[0]), 32) != 1) return false;
    std::string pub;
    if (!PublicFromSeed(seed, pub)) {
        Wipe(seed);
        return false;
    }
    out.seed32 = seed;
    out.pub32 = pub;
    Wipe(seed);
    return true;
}

std::string FileName() {
    return "river_device.key";
}

bool LoadOrCreate(const std::string& path, DeviceKey& out, bool& created) {
    created = false;
    std::string file;
    if (river::e2e::ReadSmallFile(path, 512, file)) {
        // "river-device-v1\n<base64 seed>\n"
        const std::size_t nl = file.find('\n');
        std::string seedB64 = nl == std::string::npos ? std::string() : file.substr(nl + 1);
        while (!seedB64.empty() && (seedB64.back() == '\n' || seedB64.back() == '\r')) seedB64.pop_back();
        std::string seed;
        const bool ok = nl != std::string::npos && file.compare(0, nl, kFileMagic) == 0 &&
                        river::base64::DecodeToString(seedB64, seed) && PublicFromSeed(seed, out.pub32);
        if (ok) out.seed32 = seed;
        Wipe(seed);
        Wipe(seedB64);
        Wipe(file);
        return ok;
    }
    // ReadSmallFile also fails for a file that exists but is unreadable or too
    // large: only create a key when nothing is there, never over a file.
    std::error_code ec;
    if (std::filesystem::exists(path, ec) || ec) return false;
    DeviceKey fresh;
    if (!Generate(fresh)) return false;
    std::string content = std::string(kFileMagic) + "\n" + river::base64::EncodeString(fresh.seed32) + "\n";
    const bool written = river::e2e::WriteFileAtomic(path, content);
    Wipe(content);
    if (!written) return false;
    out = fresh;
    created = true;
    return true;
}

std::string LoginMessage(const std::string& scramAuthMessage) {
    return "river-device-v1|" + scramAuthMessage;
}

std::string Sign(const DeviceKey& key, const std::string& message) {
    Pkey pkey;
    pkey.p = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, U(key.seed32), key.seed32.size());
    MdCtx ctx;
    if (pkey.p == nullptr || ctx.p == nullptr ||
        EVP_DigestSignInit(ctx.p, nullptr, nullptr, nullptr, pkey.p) != 1)
        return "";
    std::string sig(kSignatureBytes, '\0');
    std::size_t len = sig.size();
    if (EVP_DigestSign(ctx.p, reinterpret_cast<unsigned char*>(&sig[0]), &len, U(message), message.size()) != 1 ||
        len != kSignatureBytes)
        return "";
    return sig;
}

bool Verify(const std::string& pub32, const std::string& message, const std::string& sig64) {
    if (pub32.size() != kPublicKeyBytes || sig64.size() != kSignatureBytes) return false;
    Pkey pkey;
    pkey.p = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, U(pub32), pub32.size());
    MdCtx ctx;
    if (pkey.p == nullptr || ctx.p == nullptr ||
        EVP_DigestVerifyInit(ctx.p, nullptr, nullptr, nullptr, pkey.p) != 1)
        return false;
    return EVP_DigestVerify(ctx.p, U(sig64), sig64.size(), U(message), message.size()) == 1;
}

std::string Fingerprint(const std::string& pub32) {
    return river::e2e::Fingerprint(pub32);
}

}  // namespace river::device
