// Attachment offers (room broadcast) and E2E chunk relay between two peers.

#include "common/base64.h"
#include "common/e2e_crypto.h"
#include "common/protocol/messages.h"
#include "common/protocol/wire.h"
#include "common/security_utils.h"
#include "server/chat_server.h"
#include "src/server/server_internal.h"

using namespace river::protocol;
using namespace river::server_detail;

ChatServer::Flow ChatServer::OnAttachOffer(Connection& conn, const std::string& args) {
    if (++conn.attachmentsInWindow > kMaxAttachmentsPerMinute) {
        SendLine(conn.socket, "SYSTEM: LIMITE DE ADJUNTOS EXCEDIDO.");
        return Flow::Continue;
    }
    if (std::char_traits<char>::length(kAttach2) + args.size() > kMaxAttachmentControlBytes) {
        SendLine(conn.socket, "SYSTEM: ADJUNTO RECHAZADO POR TAMANO.");
        return Flow::Continue;
    }
    AttachOffer msg;
    std::string name, nameB64, mime, mimeB64;
    unsigned long long size = 0;
    const bool valid =
        ParseAttachOffer(args, msg) && !msg.id.empty() && msg.id.size() <= kMaxAttachmentIdChars &&
        !HasControlOrSeparator(msg.id) && (msg.kind == "image" || msg.kind == "video" || msg.kind == "file") &&
        DecodeB64Field(msg.nameB64, name, nameB64) && !name.empty() && name.size() <= kMaxAttachmentNameBytes &&
        DecodeB64Field(msg.mimeB64, mime, mimeB64) && mime.size() <= kMaxAttachmentMimeBytes &&
        ParseStrictUnsigned(msg.size, kMaxAttachmentBytes, size) && size > 0;
    if (!valid) {
        SendLine(conn.socket, "SYSTEM: ADJUNTO RECHAZADO.");
        return Flow::Continue;
    }
    Broadcast("ATTACH2:" + conn.nick + ":" + msg.id + ":" + msg.kind + ":" + nameB64 + ":" + mimeB64 + ":" +
              std::to_string(size));
    return Flow::Continue;
}

ChatServer::Flow ChatServer::OnAttachmentChunk(Connection& conn, const std::string& payload) {
    if (!conn.authed || ++conn.attachmentChunksInWindow > kMaxAttachmentChunksPerMinute ||
        !RelayAttachmentChunk(conn.nick, payload)) {
        SendLine(conn.socket, "SYSTEM: ADJUNTO RECHAZADO.");
    }
    return Flow::Continue;
}

bool ChatServer::RelayAttachmentChunk(const std::string& fromNick, const std::string& payload) {
    ChunkFrame frame;
    if (!ParseChunkFrame(payload, frame) || !IsValidUsername(frame.peer) || frame.attachmentId.empty() ||
        frame.attachmentId.size() > kMaxAttachmentIdChars || frame.total == 0 || frame.index >= frame.total ||
        frame.envelope.size() < river::e2e::kEnvelopeOverhead || frame.envelope.size() > kMaxChunkEnvelopeBytes) {
        return false;
    }
    const std::string target = frame.peer;
    frame.peer = fromNick;  // relayed with the sender's name in the peer slot
    const std::string outbound = BuildChunkFrame(frame);

    std::lock_guard<std::mutex> lk(clientsMutex_);
    for (auto& [sock, cl] : clients_) {
        if (cl.auth && cl.nick == target) {
            return SendFrameLocked(sock, kFrameTypeAttachmentChunk, outbound);
        }
    }
    return false;
}

