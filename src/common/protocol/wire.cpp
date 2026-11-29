#include "common/protocol/wire.h"

#include <sstream>

#include "common/base64.h"

namespace river::protocol {

bool StartsWith(const std::string& value, const std::string& prefix) {
    return value.rfind(prefix, 0) == 0;
}

std::vector<std::string> SplitFields(const std::string& input, char separator) {
    std::vector<std::string> fields;
    std::size_t start = 0;
    while (true) {
        const std::size_t sep = input.find(separator, start);
        if (sep == std::string::npos) {
            fields.push_back(input.substr(start));
            return fields;
        }
        fields.push_back(input.substr(start, sep - start));
        start = sep + 1;
    }
}

std::vector<std::string> SplitWhitespace(const std::string& input) {
    std::stringstream ss(input);
    std::vector<std::string> parts;
    std::string part;
    while (ss >> part) parts.push_back(part);
    return parts;
}

std::string RestAfterToken(const std::string& command, std::size_t tokenIndex) {
    std::size_t pos = 0;
    for (std::size_t i = 0; i < tokenIndex; ++i) {
        pos = command.find_first_not_of(" \t", pos);
        if (pos == std::string::npos) return "";
        pos = command.find_first_of(" \t", pos);
        if (pos == std::string::npos) return "";
    }
    pos = command.find_first_not_of(" \t", pos);
    return pos == std::string::npos ? "" : command.substr(pos);
}

bool ParseStrictUnsigned(const std::string& text, unsigned long long maxValue, unsigned long long& out) {
    if (text.empty() || text.size() > 19) return false;
    unsigned long long value = 0;
    for (char c : text) {
        if (c < '0' || c > '9') return false;
        value = value * 10 + static_cast<unsigned long long>(c - '0');
    }
    if (value > maxValue) return false;
    out = value;
    return true;
}

bool HasControlOrSeparator(const std::string& value) {
    for (unsigned char c : value) {
        if (c < 0x20 || c == 0x7f || c == ':' || c == '|') return true;
    }
    return false;
}

bool DecodeB64Field(const std::string& b64, std::string& decoded, std::string& canonical) {
    if (!river::base64::DecodeToString(b64, decoded)) return false;
    canonical = river::base64::EncodeString(decoded);
    return true;
}

void AppendU16(std::string& out, std::uint16_t value) {
    out.push_back(static_cast<char>((value >> 8) & 0xff));
    out.push_back(static_cast<char>(value & 0xff));
}

void AppendU32(std::string& out, std::uint32_t value) {
    out.push_back(static_cast<char>((value >> 24) & 0xff));
    out.push_back(static_cast<char>((value >> 16) & 0xff));
    out.push_back(static_cast<char>((value >> 8) & 0xff));
    out.push_back(static_cast<char>(value & 0xff));
}

void AppendSizedString(std::string& out, const std::string& value) {
    AppendU16(out, static_cast<std::uint16_t>(value.size()));
    out.append(value);
}

bool ReadU16(const std::string& input, std::size_t& offset, std::uint16_t& value) {
    if (offset + 2 > input.size()) return false;
    value = static_cast<std::uint16_t>((static_cast<unsigned char>(input[offset]) << 8) |
                                       static_cast<unsigned char>(input[offset + 1]));
    offset += 2;
    return true;
}

bool ReadU32(const std::string& input, std::size_t& offset, std::uint32_t& value) {
    if (offset + 4 > input.size()) return false;
    value = (static_cast<std::uint32_t>(static_cast<unsigned char>(input[offset])) << 24) |
            (static_cast<std::uint32_t>(static_cast<unsigned char>(input[offset + 1])) << 16) |
            (static_cast<std::uint32_t>(static_cast<unsigned char>(input[offset + 2])) << 8) |
            static_cast<std::uint32_t>(static_cast<unsigned char>(input[offset + 3]));
    offset += 4;
    return true;
}

bool ReadSizedString(const std::string& input, std::size_t& offset, std::string& value) {
    std::uint16_t size = 0;
    if (!ReadU16(input, offset, size) || offset + size > input.size()) return false;
    value.assign(input.data() + offset, size);
    offset += size;
    return true;
}

}  // namespace river::protocol
