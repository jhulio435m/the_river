#pragma once

// Low-level helpers for the v2 wire format (PROTOCOL_V2.md): text fields
// separated by ':' / '|' / whitespace, strict numbers and base64, and the
// big-endian binary fields used by attachment chunk frames. Shared by the
// server, the GUI client and the admin console so every side splits and
// validates input the same way.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace river::protocol {

bool StartsWith(const std::string& value, const std::string& prefix);

// Splits on `separator`, keeping empty fields ("a::b" -> {"a", "", "b"}).
std::vector<std::string> SplitFields(const std::string& input, char separator = ':');

// Whitespace-separated tokens (runs of spaces/tabs collapse).
std::vector<std::string> SplitWhitespace(const std::string& input);

// Text after the first `tokenIndex` whitespace-separated tokens, with its
// inner spacing preserved ("/kick bob  too loud", 2 -> "too loud").
std::string RestAfterToken(const std::string& command, std::size_t tokenIndex);

// Decimal digits only (no sign, no whitespace) and value <= maxValue.
bool ParseStrictUnsigned(const std::string& text, unsigned long long maxValue, unsigned long long& out);

// True if `value` holds a control byte, DEL, ':' or '|'. Such values must not
// be relayed inside a ':'/'|' separated line.
bool HasControlOrSeparator(const std::string& value);

// Strict base64 decode; `canonical` receives the re-encoded form so only
// canonical base64 is ever relayed.
bool DecodeB64Field(const std::string& b64, std::string& decoded, std::string& canonical);

// Big-endian binary fields (attachment chunk frames).
void AppendU16(std::string& out, std::uint16_t value);
void AppendU32(std::string& out, std::uint32_t value);
void AppendSizedString(std::string& out, const std::string& value);  // u16 length + bytes
bool ReadU16(const std::string& input, std::size_t& offset, std::uint16_t& value);
bool ReadU32(const std::string& input, std::size_t& offset, std::uint32_t& value);
bool ReadSizedString(const std::string& input, std::size_t& offset, std::string& value);

}  // namespace river::protocol
