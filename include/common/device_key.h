#pragma once

// Per-installation device key (Ed25519), like an SSH key without passphrase:
// generated on the device, never leaves it, and signs every login. The server
// only accepts devices enrolled for the account (PROTOCOL_V2.md "Device keys").

#include <cstddef>
#include <string>

namespace river::device {

constexpr std::size_t kPublicKeyBytes = 32;
constexpr std::size_t kSignatureBytes = 64;

struct DeviceKey {
    std::string seed32;  // Ed25519 private seed
    std::string pub32;
};

bool Generate(DeviceKey& out);

// "river_device.key": one key per installation, shared by every account used
// there (an account rename at first login keeps its device). File name only.
std::string FileName();

// Loads the key at `path`, or creates it (0600, atomic) when the file does
// not exist. `created` tells which. False if the file exists but is invalid:
// it is never overwritten, so a corrupt file cannot silently become a new
// device.
bool LoadOrCreate(const std::string& path, DeviceKey& out, bool& created);

// What a login signs: binds the signature to this SCRAM exchange (user,
// HWID and both nonces), so it cannot be replayed in another login.
std::string LoginMessage(const std::string& scramAuthMessage);

// 64-byte signature, or "" on error.
std::string Sign(const DeviceKey& key, const std::string& message);
bool Verify(const std::string& pub32, const std::string& message, const std::string& sig64);

// Same format as the E2E key fingerprints: 8 groups of 4 hex digits.
std::string Fingerprint(const std::string& pub32);

}  // namespace river::device
