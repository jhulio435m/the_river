// Attachments: offers, requests, upload workers, chunk frames and .part files.

#include "client/chat_client.h"

#include <chrono>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "client/attachment_utils.h"
#include "client/platform_runtime.h"
#include "common/base64.h"
#include "common/e2e_crypto.h"
#include "common/protocol/messages.h"
#include "common/scram.h"
#include "common/security_utils.h"
#include "common/shared_config.h"
#include "common/tor_connection.h"
#include "src/client/chat_client_internal.h"

using namespace river::client_detail;

namespace attachment_part {

std::string PartPathFor(const std::string& targetPath) {
    return targetPath + ".part";
}

std::shared_ptr<std::fstream> CreatePartFile(const std::string& partPath) {
    // Exclusive create: another transfer's .part (or any existing file) is never
    // truncated or shared. An in|out fstream will not create a missing file.
    if (partPath.empty() || !CreateFileExclusive(partPath)) return nullptr;
    auto file = std::make_shared<std::fstream>(partPath, std::ios::binary | std::ios::in | std::ios::out);
    if (!file->is_open()) {
        RemovePartFile(partPath);
        return nullptr;
    }
    return file;
}

std::shared_ptr<std::fstream> CreateUniquePartFile(const std::string& targetPath, std::string& partPath) {
    partPath.clear();
    if (targetPath.empty()) return nullptr;
    static std::atomic<unsigned long long> counter{0};
    for (int attempt = 0; attempt < 64; ++attempt) {
        std::string candidate = PartPathFor(targetPath);
        if (attempt > 0) {
            candidate = targetPath + "." + river::scram::RandomNonceHex(4) + "-" +
                        std::to_string(counter.fetch_add(1)) + ".part";
        }
        auto file = CreatePartFile(candidate);
        if (file) {
            partPath = candidate;
            return file;
        }
    }
    return nullptr;
}

int ExpectedChunkCount(std::size_t totalSize) {
    if (totalSize == 0) return 1;
    return static_cast<int>((totalSize + kAttachmentBinaryChunkBytes - 1) / kAttachmentBinaryChunkBytes);
}

std::size_t ExpectedChunkSize(std::size_t totalSize, int totalChunks, int index) {
    if (index < 0 || index >= totalChunks) return 0;
    const std::size_t start = static_cast<std::size_t>(index) * kAttachmentBinaryChunkBytes;
    if (start >= totalSize) return 0;
    return std::min(kAttachmentBinaryChunkBytes, totalSize - start);
}

bool WriteChunkAt(std::fstream& file, int index, const std::string& data) {
    if (index < 0 || !file.is_open()) return false;
    file.clear();
    if (data.empty()) return true;
    const std::streamoff offset =
        static_cast<std::streamoff>(index) * static_cast<std::streamoff>(kAttachmentBinaryChunkBytes);
    file.seekp(offset, std::ios::beg);
    if (!file.good()) return false;
    file.write(data.data(), static_cast<std::streamsize>(data.size()));
    return file.good();
}

bool FinalizePartFile(const std::string& partPath,
                      const std::string& targetPath,
                      std::size_t expectedSize,
                      const std::string& expectedSha256,
                      std::string& error) {
    std::streamoff actualSize = -1;
    {
        std::ifstream input(partPath, std::ios::binary | std::ios::ate);
        if (input.is_open()) actualSize = input.tellg();
    }
    if (actualSize < 0 || static_cast<std::size_t>(actualSize) != expectedSize || expectedSize > kMaxAttachmentBytes) {
        RemovePartFile(partPath);
        error = "Attachment integrity check failed.";
        return false;
    }
    if (!expectedSha256.empty()) {
        const std::string actualSha256 = HashFileSha256(partPath);
        if (actualSha256.empty() || !ConstantTimeEquals(actualSha256, expectedSha256)) {
            RemovePartFile(partPath);
            error = "Attachment integrity check failed.";
            return false;
        }
    }
    if (std::rename(partPath.c_str(), targetPath.c_str()) != 0) {
        // Windows rename() fails when the destination already exists.
        std::remove(targetPath.c_str());
        if (std::rename(partPath.c_str(), targetPath.c_str()) != 0) {
            RemovePartFile(partPath);
            error = "Could not save the received attachment.";
            return false;
        }
    }
    return true;
}

void RemovePartFile(const std::string& partPath) {
    if (!partPath.empty()) std::remove(partPath.c_str());
}

}  // namespace attachment_part

void ChatClient::ReapFinishedUploads(bool joinAll) {
    std::vector<std::thread> toJoin;
    {
        std::lock_guard<std::mutex> lock(uploadsMutex_);
        for (auto it = uploads_.begin(); it != uploads_.end();) {
            if (joinAll || it->done->load()) {
                toJoin.push_back(std::move(it->thread));
                it = uploads_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& thread : toJoin) {
        if (thread.joinable()) thread.join();
    }
}

void ChatClient::StartAttachmentUpload(const UploadJob& job) {
    ReapFinishedUploads(false);
    if (stopRequested_.load()) return;
    // Uploads run off the receive thread so heartbeats and chat keep flowing
    // while a large file streams to the requester. At most kMaxConcurrentUploads
    // run at once (one per requester+id); the rest wait in a bounded queue.
    const std::string key = job.requester + "|" + job.attachmentId;
    bool busy = false;
    {
        std::lock_guard<std::mutex> lock(uploadsMutex_);
        if (activeUploadKeys_.count(key) > 0) return;  // duplicate of an upload in flight
        for (const auto& queued : uploadQueue_) {
            if (queued.requester == job.requester && queued.attachmentId == job.attachmentId) return;
        }
        if (uploadWorkersRunning_ < kMaxConcurrentUploads) {
            activeUploadKeys_.insert(key);
            ++uploadWorkersRunning_;
            auto done = std::make_shared<std::atomic<bool>>(false);
            std::thread worker(&ChatClient::RunUploadWorker, this, job, done);
            uploads_.push_back({std::move(worker), done});
        } else if (uploadQueue_.size() < kMaxQueuedUploads) {
            uploadQueue_.push_back(job);
        } else {
            busy = true;
        }
    }
    if (busy) {
        SealAndSendLine(true, job.requester, job.requesterPub,
                        "@attacherr|" + job.attachmentId + "|" + river::base64::EncodeString("Ocupado, reintenta"));
    }
}

void ChatClient::RunUploadWorker(UploadJob job, std::shared_ptr<std::atomic<bool>> done) {
    while (true) {
        if (!stopRequested_.load() && job.generation == connGeneration_.load()) HandleAttachmentRequest(job);
        std::lock_guard<std::mutex> lock(uploadsMutex_);
        activeUploadKeys_.erase(job.requester + "|" + job.attachmentId);
        if (stopRequested_.load() || uploadQueue_.empty()) {
            --uploadWorkersRunning_;
            break;
        }
        job = uploadQueue_.front();
        uploadQueue_.pop_front();
        activeUploadKeys_.insert(job.requester + "|" + job.attachmentId);
    }
    done->store(true);
}

void ChatClient::ClearQueuedUploads() {
    std::lock_guard<std::mutex> lock(uploadsMutex_);
    uploadQueue_.clear();
}

void ChatClient::DiscardIncomingTransfer(IncomingAttachmentTransfer& transfer) {
    if (transfer.partFile) {
        transfer.partFile->close();
        transfer.partFile.reset();
    }
    attachment_part::RemovePartFile(transfer.partPath);
    transfer.partPath.clear();
}

void ChatClient::FailPendingIncomingAttachments(const std::string& reason) {
    std::map<std::string, IncomingAttachmentTransfer> pending;
    {
        std::lock_guard<std::mutex> lock(incomingAttachmentMutex_);
        pending.swap(incomingAttachments_);
    }
    for (auto& entry : pending) DiscardIncomingTransfer(entry.second);
    state_.FailRequestedAttachments();
    if (!pending.empty()) state_.SetLastError(reason);
}

bool ChatClient::SendAttachment(const std::string& fromUser, const AttachmentDraft& attachment) {
    if (fromUser.empty()) {
        state_.SetLastError(UiText("No authenticated identity to send attachments.",
                                   "No hay identidad autenticada para enviar adjuntos."));
        return false;
    }
    if (attachment.localPath.empty() || attachment.displayName.empty()) {
        state_.SetLastError(UiText("Invalid attachment.", "Adjunto invalido."));
        return false;
    }
    if (attachment.sizeBytes > kMaxAttachmentBytes) {
        state_.SetLastError(UiText("Attachment too large. Current limit: " + FormatAttachmentSize(kMaxAttachmentBytes) + ".",
                                   "Adjunto demasiado grande. Limite actual: " + FormatAttachmentSize(kMaxAttachmentBytes) + "."));
        return false;
    }

    const std::string id = GenerateAttachmentId();
    {
        std::lock_guard<std::mutex> lock(offeredAttachmentMutex_);
        offeredAttachments_[id] = attachment;
    }

    const std::string kind =
        attachment.kind == AttachmentKind::Image ? "image" :
        attachment.kind == AttachmentKind::Video ? "video" : "file";
    if (SendRawLine("[ATTACH2]:" + id + ":" + kind + ":" +
                    river::base64::EncodeString(attachment.displayName) + ":" +
                    river::base64::EncodeString(attachment.mimeType) + ":" +
                    std::to_string(attachment.sizeBytes) + "\n") < 0) {
        std::lock_guard<std::mutex> lock(offeredAttachmentMutex_);
        offeredAttachments_.erase(id);
        state_.SetLastError(UiText("Could not announce the attachment.", "No se pudo anunciar el adjunto."));
        return false;
    }

    state_.SetStatusDetail(UiText("Attachment announced: " + attachment.displayName,
                                  "Adjunto anunciado: " + attachment.displayName));
    state_.ClearLastError();
    return true;
}

bool ChatClient::RequestAttachment(const AttachmentPayload& attachment, const std::string& savePath, const std::string& mode) {
    if (attachment.ownerUser.empty() || !IsValidAttachmentId(attachment.id) || savePath.empty() ||
        mode.find_first_of("|:") != std::string::npos) {
        state_.SetLastError(UiText("Invalid attachment request.", "Solicitud de adjunto invalida."));
        return false;
    }
    if (attachment.sizeBytes > kMaxAttachmentBytes) {
        state_.SetLastError(UiText("Attachment too large. Current limit: " + FormatAttachmentSize(kMaxAttachmentBytes) + ".",
                                   "Adjunto demasiado grande. Limite actual: " + FormatAttachmentSize(kMaxAttachmentBytes) + "."));
        return false;
    }

    IncomingAttachmentTransfer transfer;
    transfer.attachment = attachment;
    transfer.ownerUser = attachment.ownerUser;
    transfer.mode = mode;
    transfer.targetPath = savePath;
    const std::string key = attachment.ownerUser + "|" + attachment.id;
    IncomingAttachmentTransfer replaced;
    {
        std::lock_guard<std::mutex> lock(incomingAttachmentMutex_);
        auto existing = incomingAttachments_.find(key);
        if (existing != incomingAttachments_.end()) {
            replaced = std::move(existing->second);
            existing->second = std::move(transfer);
        } else {
            incomingAttachments_.emplace(key, std::move(transfer));
        }
    }
    DiscardIncomingTransfer(replaced);
    state_.UpdateAttachmentState(attachment.ownerUser, attachment.id, AttachmentTransferState::Requested);

    // Attachment control goes as [PMX] (E2E, never queued offline by the server).
    if (!SendSealedToUser(attachment.ownerUser, "@attachreq|" + attachment.id + "|" + mode, true)) {
        IncomingAttachmentTransfer dropped;
        {
            std::lock_guard<std::mutex> lock(incomingAttachmentMutex_);
            auto it = incomingAttachments_.find(key);
            if (it != incomingAttachments_.end()) {
                dropped = std::move(it->second);
                incomingAttachments_.erase(it);
            }
        }
        DiscardIncomingTransfer(dropped);
        state_.UpdateAttachmentState(attachment.ownerUser, attachment.id, AttachmentTransferState::Available);
        state_.SetLastError(UiText("Could not request the attachment.", "No se pudo solicitar el adjunto."));
        return false;
    }
    return true;
}

bool ChatClient::HandleAttachmentBroadcast(const std::string& line) {
    // ATTACH2:<fromUser>:<id>:<kind>:<nameB64>:<mimeB64>:<size>
    if (line.rfind("ATTACH2:", 0) != 0) return false;
    const std::vector<std::string> parts = SplitByDelimiter(line.substr(8), ':');
    if (parts.size() != 6) return true;

    const std::string& sender = parts[0];
    AttachmentPayload attachment;
    attachment.id = parts[1];
    attachment.ownerUser = sender;
    attachment.kind =
        parts[2] == "image" ? AttachmentKind::Image :
        parts[2] == "video" ? AttachmentKind::Video : AttachmentKind::File;
    if (!river::base64::DecodeToString(parts[3], attachment.displayName) ||
        !river::base64::DecodeToString(parts[4], attachment.mimeType)) {
        return true;
    }
    long long size = 0;
    if (!ParseUnixTs(parts[5], size)) return true;
    attachment.sizeBytes = static_cast<std::size_t>(size);
    if (attachment.sizeBytes > kMaxAttachmentBytes || !IsValidAttachmentId(attachment.id) ||
        !IsValidUsername(sender) || attachment.displayName.empty()) {
        return true;
    }
    attachment.state = AttachmentTransferState::Available;

    if (sender == CurrentUser()) {
        std::lock_guard<std::mutex> lock(offeredAttachmentMutex_);
        auto it = offeredAttachments_.find(attachment.id);
        if (it != offeredAttachments_.end()) attachment.localPath = it->second.localPath;
    }

    state_.AddAttachmentOffer(sender, attachment);
    return true;
}

void ChatClient::HandleAttachmentRequest(const UploadJob& job) {
    const std::string& requester = job.requester;
    const std::string& requesterPub = job.requesterPub;
    const std::string& attachmentId = job.attachmentId;
    const std::string& mode = job.mode;
    auto sendError = [&](const std::string& text) {
        SealAndSendLine(true, requester, requesterPub,
                        "@attacherr|" + attachmentId + "|" + river::base64::EncodeString(text));
    };

    AttachmentDraft draft;
    {
        std::lock_guard<std::mutex> lock(offeredAttachmentMutex_);
        auto it = offeredAttachments_.find(attachmentId);
        if (it == offeredAttachments_.end()) {
            sendError("Attachment unavailable.");
            return;
        }
        draft = it->second;
    }

    std::ifstream input(draft.localPath, std::ios::binary);
    if (!input.is_open()) {
        sendError("Could not open the source attachment.");
        return;
    }

    if (draft.sizeBytes > kMaxAttachmentBytes) {
        sendError("Attachment exceeds the transfer limit.");
        return;
    }

    const std::string contentSha256 = HashFileSha256(draft.localPath);
    if (contentSha256.empty()) {
        sendError("Could not hash the source attachment.");
        return;
    }
    const std::string kind =
        draft.kind == AttachmentKind::Image ? "image" :
        draft.kind == AttachmentKind::Video ? "video" : "file";
    const std::size_t totalChunks = draft.sizeBytes == 0 ? 1 : (draft.sizeBytes + kAttachmentBinaryChunkBytes - 1) / kAttachmentBinaryChunkBytes;

    if (!SealAndSendLine(true,
                         requester,
                         requesterPub,
                         "@attachmeta|" + attachmentId + "|" + kind + "|" +
                             river::base64::EncodeString(draft.displayName) + "|" +
                             river::base64::EncodeString(draft.mimeType) + "|" +
                             std::to_string(draft.sizeBytes) + "|" + mode + "|" +
                             std::to_string(totalChunks) + "|" + contentSha256)) {
        return;
    }

    const std::string me = CurrentUser();
    const std::string context = "att:" + attachmentId;
    for (std::size_t index = 0; index < totalChunks; ++index) {
        if (stopRequested_.load() || job.generation != connGeneration_.load()) return;
        std::string plainChunk;
        if (draft.sizeBytes > 0) {
            std::vector<char> buffer(kAttachmentBinaryChunkBytes);
            input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
            const std::streamsize got = input.gcount();
            if (got <= 0) {
                sendError("Transferencia interrumpida.");
                return;
            }
            plainChunk.assign(buffer.data(), static_cast<std::size_t>(got));
        }
        // Each chunk is its own E2E envelope, sealed owner -> requester.
        std::string encryptedChunk;
        if (me.empty() ||
            !SealWithIdentity(context, me, requester, requesterPub, plainChunk, encryptedChunk) ||
            !SendAttachmentChunkFrame(requester,
                                      attachmentId,
                                      static_cast<int>(index),
                                      static_cast<int>(totalChunks),
                                      encryptedChunk)) {
            sendError("Transferencia interrumpida.");
            return;
        }
    }
}

void ChatClient::FinishIncomingAttachment(IncomingAttachmentTransfer transfer) {
    // Close the stream before hashing/renaming (Windows cannot rename an open file).
    bool ok = true;
    std::string error;
    if (transfer.partFile) {
        transfer.partFile->flush();
        ok = transfer.partFile->good();
        transfer.partFile->close();
        transfer.partFile.reset();
    }
    if (!ok) {
        attachment_part::RemovePartFile(transfer.partPath);
        error = "Could not save the received attachment.";
    } else {
        ok = attachment_part::FinalizePartFile(transfer.partPath,
                                               transfer.targetPath,
                                               transfer.attachment.sizeBytes,
                                               transfer.attachment.contentSha256,
                                               error);
    }
    if (!ok) {
        state_.UpdateAttachmentState(transfer.ownerUser, transfer.attachment.id, AttachmentTransferState::Failed);
        state_.SetLastError(error);
        return;
    }

    state_.UpdateAttachmentState(transfer.ownerUser,
                                 transfer.attachment.id,
                                 AttachmentTransferState::Received,
                                 transfer.targetPath);
    state_.SetStatusDetail(UiText("Attachment received: " + transfer.attachment.displayName,
                                  "Adjunto recibido: " + transfer.attachment.displayName));
    state_.AddSystemLog("SYSTEM: Attachment received and saved to " + transfer.targetPath);
    if (transfer.attachment.kind != AttachmentKind::File &&
        !IsAttachmentSafeToOpen(transfer.attachment.kind, transfer.targetPath)) {
        state_.AddSystemLog("SYSTEM: [!] " + transfer.attachment.displayName +
                            " no tiene una extension de imagen/video permitida: no se abrira desde el chat. "
                            "Usa Guardar como... y revisalo antes de ejecutarlo.");
    }
    state_.ClearLastError();
}

bool ChatClient::HandleAttachmentPrivateControl(const std::string& sender,
                                                const std::string& senderPub,
                                                const std::string& payload,
                                                bool unverifiedKey) {
    if (payload.rfind("@attachreq|", 0) == 0) {
        const std::vector<std::string> parts = SplitByDelimiter(payload, '|');
        if (parts.size() < 3 || !IsValidAttachmentId(parts[1]) || parts[2].find(':') != std::string::npos ||
            parts[2].size() > 32) {
            return true;
        }
        UploadJob job;
        job.requester = sender;
        job.requesterPub = senderPub;
        job.attachmentId = parts[1];
        job.mode = parts[2];
        job.generation = connGeneration_.load();
        if (unverifiedKey) {
            // The requester's key changed and was not accepted: hold the upload.
            bool added = false;
            {
                std::lock_guard<std::mutex> lock(peerMutex_);
                auto& held = heldUploads_[sender];
                bool duplicate = false;
                for (const auto& existing : held) duplicate = duplicate || existing.attachmentId == job.attachmentId;
                if (!duplicate && held.size() < kMaxHeldUploadsPerPeer) {
                    held.push_back(job);
                    added = true;
                }
            }
            if (added) {
                state_.AddSystemLog("SYSTEM: Solicitud de adjunto de " + sender +
                                    " retenida: su clave cambio. Usa /trust " + sender +
                                    " para aceptar la nueva clave.");
            }
            return true;
        }
        StartAttachmentUpload(job);
        return true;
    }

    if (payload.rfind("@attachmeta|", 0) == 0) {
        const std::vector<std::string> parts = SplitByDelimiter(payload, '|');
        if (parts.size() < 8 || !IsValidAttachmentId(parts[1])) return true;

        const std::string key = sender + "|" + parts[1];
        IncomingAttachmentTransfer dropped;
        std::string failure;
        {
            std::lock_guard<std::mutex> lock(incomingAttachmentMutex_);
            auto pending = incomingAttachments_.find(key);
            if (pending == incomingAttachments_.end()) return true;
            IncomingAttachmentTransfer& transfer = pending->second;
            if (transfer.partFile) return true;  // duplicate metadata for a transfer already in flight
            if (unverifiedKey) failure = "La clave de " + sender + " cambio: usa /trust " + sender +
                                         " y vuelve a pedir el adjunto.";
            transfer.ownerUser = sender;
            transfer.ownerPub = senderPub;
            transfer.attachment.id = parts[1];
            transfer.attachment.ownerUser = sender;
            transfer.attachment.kind =
                parts[2] == "image" ? AttachmentKind::Image :
                parts[2] == "video" ? AttachmentKind::Video : AttachmentKind::File;
            river::base64::DecodeToString(parts[3], transfer.attachment.displayName);
            river::base64::DecodeToString(parts[4], transfer.attachment.mimeType);
            transfer.attachment.sizeBytes = static_cast<std::size_t>(std::strtoull(parts[5].c_str(), nullptr, 10));
            transfer.mode = parts[6];
            transfer.totalChunks = std::atoi(parts[7].c_str());
            if (parts.size() >= 9) transfer.attachment.contentSha256 = parts[8];
            transfer.receivedChunks = 0;
            transfer.attachment.state = AttachmentTransferState::Requested;
            if (transfer.targetPath.empty())
                transfer.targetPath = BuildAttachmentCachePath(sender, parts[1], transfer.attachment.displayName);

            if (!failure.empty()) {
                // unverified sender key (set above)
            } else if (transfer.attachment.sizeBytes > kMaxAttachmentBytes) {
                failure = "Attachment exceeds the transfer limit.";
            } else if (transfer.totalChunks != attachment_part::ExpectedChunkCount(transfer.attachment.sizeBytes)) {
                failure = "Attachment metadata is invalid.";
            } else {
                transfer.receivedIndices.assign(static_cast<std::size_t>(transfer.totalChunks), false);
                // Exclusive, unique .part name: never truncates another transfer's file.
                transfer.partFile = attachment_part::CreateUniquePartFile(transfer.targetPath, transfer.partPath);
                if (!transfer.partFile) {
                    transfer.partPath.clear();
                    failure = "Could not save the received attachment.";
                }
            }
            if (!failure.empty()) {
                dropped = std::move(transfer);
                incomingAttachments_.erase(pending);
            }
        }
        if (!failure.empty()) {
            DiscardIncomingTransfer(dropped);
            state_.UpdateAttachmentState(sender, parts[1], AttachmentTransferState::Failed);
            state_.SetLastError(failure);
        }
        return true;
    }

    if (payload.rfind("@attacherr|", 0) == 0) {
        const std::vector<std::string> parts = SplitByDelimiter(payload, '|');
        if (parts.size() < 3) return true;

        std::string errorText;
        river::base64::DecodeToString(parts[2], errorText);
        IncomingAttachmentTransfer dropped;
        {
            std::lock_guard<std::mutex> lock(incomingAttachmentMutex_);
            auto it = incomingAttachments_.find(sender + "|" + parts[1]);
            if (it != incomingAttachments_.end()) {
                dropped = std::move(it->second);
                incomingAttachments_.erase(it);
            }
        }
        DiscardIncomingTransfer(dropped);
        state_.UpdateAttachmentState(sender, parts[1], AttachmentTransferState::Failed);
        state_.SetLastError(errorText.empty() ? UiText("Could not transfer the attachment.", "No se pudo transferir el adjunto.")
                                           : UiText(errorText));
        return true;
    }

    return false;
}

bool ChatClient::SendAttachmentChunkFrame(const std::string& target,
                                          const std::string& attachmentId,
                                          int index,
                                          int totalChunks,
                                          const std::string& encryptedChunk) {
    if (target.empty() || target.size() > 255 ||
        attachmentId.empty() || attachmentId.size() > 255 ||
        index < 0 || totalChunks <= 0 ||
        encryptedChunk.empty()) {
        return false;
    }

    river::protocol::ChunkFrame frame;
    frame.peer = target;
    frame.attachmentId = attachmentId;
    frame.index = static_cast<std::uint32_t>(index);
    frame.total = static_cast<std::uint32_t>(totalChunks);
    frame.envelope = encryptedChunk;
    const std::string payload = river::protocol::BuildChunkFrame(frame);

    std::lock_guard<std::mutex> lock(socketMutex_);
    return IsSocketValid(socket_) && SendFrame(socket_, kFrameTypeAttachmentChunk, payload);
}

bool ChatClient::HandleAttachmentChunkFrame(const std::string& payload) {
    river::protocol::ChunkFrame frame;
    if (!river::protocol::ParseChunkFrame(payload, frame) || frame.total == 0 ||
        frame.total > (kMaxAttachmentBytes + kAttachmentBinaryChunkBytes - 1) / kAttachmentBinaryChunkBytes ||
        frame.index >= frame.total || !IsValidAttachmentId(frame.attachmentId)) {
        return true;
    }
    const std::string& sender = frame.peer;
    const std::string& attachmentId = frame.attachmentId;
    const std::uint32_t index = frame.index;
    const std::uint32_t totalChunks = frame.total;

    const std::string key = sender + "|" + attachmentId;
    std::string ownerPub;
    {
        std::lock_guard<std::mutex> lock(incomingAttachmentMutex_);
        auto it = incomingAttachments_.find(key);
        if (it == incomingAttachments_.end() || !it->second.partFile) return true;
        ownerPub = it->second.ownerPub;
    }

    // Chunk envelopes are sealed owner -> requester with context "att:<id>".
    std::string plainChunk;
    const std::string me = CurrentUser();
    const bool opened = !ownerPub.empty() && !me.empty() &&
                        OpenWithIdentity("att:" + attachmentId, sender, me, ownerPub,
                                         frame.envelope, plainChunk) &&
                        plainChunk.size() <= kAttachmentBinaryChunkBytes;

    IncomingAttachmentTransfer finished;
    bool done = false;
    std::string failure;
    {
        // A chunk write is at most kAttachmentBinaryChunkBytes, so it stays under the lock;
        // that keeps FailPendingIncomingAttachments from deleting the file mid-write.
        std::lock_guard<std::mutex> lock(incomingAttachmentMutex_);
        auto it = incomingAttachments_.find(key);
        if (it == incomingAttachments_.end()) return true;

        IncomingAttachmentTransfer& transfer = it->second;
        if (!transfer.partFile || transfer.totalChunks != static_cast<int>(totalChunks)) return true;
        const int chunkIndex = static_cast<int>(index);
        if (transfer.receivedIndices[index]) return true;  // duplicate

        if (!opened) {
            failure = "Attachment chunk integrity check failed.";
        } else if (plainChunk.size() != attachment_part::ExpectedChunkSize(transfer.attachment.sizeBytes,
                                                                           transfer.totalChunks,
                                                                           chunkIndex)) {
            failure = "Attachment integrity check failed.";
        } else if (!attachment_part::WriteChunkAt(*transfer.partFile, chunkIndex, plainChunk)) {
            failure = "Could not save the received attachment.";
        } else {
            transfer.receivedIndices[index] = true;
            transfer.receivedChunks++;
        }

        if (!failure.empty() || transfer.receivedChunks == transfer.totalChunks) {
            finished = std::move(transfer);
            incomingAttachments_.erase(it);
            done = failure.empty();
        }
    }
    if (!failure.empty()) {
        DiscardIncomingTransfer(finished);
        state_.UpdateAttachmentState(sender, attachmentId, AttachmentTransferState::Failed);
        state_.SetLastError(failure);
        return true;
    }
    // Hashing and renaming happen outside incomingAttachmentMutex_.
    if (done) FinishIncomingAttachment(std::move(finished));
    return true;
}

// ---------------------------------------------------------------------------
// Receive loop
// ---------------------------------------------------------------------------
