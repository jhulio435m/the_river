#pragma once

#include <string>
#include <vector>

#include "client/image_preview.h"

struct ClientUiState {
    char input[512] = "";
    char user[32] = "";
    char pass[32] = "";
    char newUser[32] = "";
    char newPass[32] = "";
    char attachPath[1024] = "";
    // Two-factor authentication: login code and the /2fa on confirmation code.
    char totpCode[32] = "";
    bool totpUseBackup = false;
    char totpConfirm[16] = "";
    // Device enrollment code from admin /newdevice (shown after DISPOSITIVO NO AUTORIZADO).
    char enrollCode[32] = "";
    bool spanishUi = false;
    // Unix time of the last /clear (river_client.cfg), so the room history the
    // server replays stays hidden after the app is restarted too.
    long long clearedThroughTs = 0;
    bool clearMarkLoaded = false;
    bool autoScroll = true;
    bool usersPanelOpen = false;
    bool attachPickerOpen = false;
    std::string attachPickerError;
    bool attachmentModalOpen = false;
    std::string attachmentModalOwner;
    std::string attachmentModalId;
    std::string attachmentModalError;
    bool attachmentModalLoading = false;
    ImagePreviewTexture attachmentPreviewTexture;
    // Read-only text viewer for .txt/.h/... attachments (loaded once per open).
    bool attachmentTextLoaded = false;
    bool attachmentTextTruncated = false;
    std::string attachmentText;

    // Composer helpers: sent-line history (Up/Down) and nickname completion (Tab).
    std::vector<std::string> inputHistory;
    int historyPos = -1;
    std::string historyDraft;
    std::vector<std::string> completionCandidates;
    bool focusComposer = false;
};
