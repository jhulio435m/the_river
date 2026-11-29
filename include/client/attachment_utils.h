#pragma once

#include <string>

#include "client/attachment_types.h"

std::string AttachmentKindToLabel(AttachmentKind kind);
std::string AttachmentStateToLabel(AttachmentTransferState state);
std::string GuessMimeTypeFromPath(const std::string& path);
AttachmentKind GuessAttachmentKindFromPath(const std::string& path);
std::string ExtractFileNameFromPath(const std::string& path);
std::string SanitizeAttachmentFileName(const std::string& fileName);
std::string FormatAttachmentSize(std::size_t sizeBytes);
// attachments_cache/<hash(owner|id)>_<sanitized name>: distinct per owner.
std::string BuildAttachmentCachePath(const std::string& ownerUser,
                                     const std::string& attachmentId,
                                     const std::string& fileName);
// True only when `path` has an image (png jpg jpeg gif bmp webp) or video
// (mp4 mkv webm mov avi m4v) extension matching `kind`. Anything else must not
// be handed to the system shell ("Open"); offer Save As instead.
bool IsAttachmentSafeToOpen(AttachmentKind kind, const std::string& path);
// True when `path` has a plain-text/source extension that the client can show
// inside its own read-only viewer (never launched through the shell).
bool IsTextPreviewable(const std::string& path);
// True when `path` has an audio extension (mp3 ogg oga opus wav flac m4a aac).
// Audio travels as kind "file" (wire-compatible); the receiver may hand these
// to the system player, like videos.
bool IsAudioFile(const std::string& path);
// Reads up to `maxBytes` of `path` as display text: CR dropped, other control
// bytes (except \n and \t) shown as '.'. `truncated` is set if the file is larger.
bool LoadTextPreview(const std::string& path, std::size_t maxBytes, std::string& text, bool& truncated,
                     std::string& error);
bool BuildAttachmentDraftFromPath(const std::string& path, AttachmentDraft& draft, std::string& error);
bool CopyFileBinary(const std::string& sourcePath, const std::string& destinationPath, std::string& error);
