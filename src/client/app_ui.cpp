#include "client/app_ui.h"
#include "client/client_settings.h"

#include <cstdio>
#include <string>

#include "imgui.h"

#include "client/ui_sections.h"

const ImWchar* UiGlyphRanges() {
    static const ImWchar kRanges[] = {
        0x0020, 0x00FF,  // Basic Latin + Latin-1 Supplement (GetGlyphRangesDefault)
        0x2010, 0x205E,  // General Punctuation: dashes, quotes, bullet, ellipsis
        0x2190, 0x21FF,  // Arrows
        0x2500, 0x257F,  // Box Drawing
        0x2580, 0x259F,  // Block Elements (U+2588 in the connection screen)
        0,
    };
    return kRanges;
}

void ApplyEliteStyle() {
    ImGuiStyle& s = ImGui::GetStyle();
    
    // BBS Style: Hard edges
    s.WindowRounding = 0.0f;
    s.FrameRounding = 0.0f;
    s.ScrollbarRounding = 0.0f;
    s.ChildRounding = 0.0f;
    s.ItemSpacing = ImVec2(8, 5);
    s.FramePadding = ImVec2(8, 5);
    s.FrameBorderSize = 1.0f;  // framed buttons and inputs
    s.DisabledAlpha = 0.45f;

    /* OLD CINEMATIC STYLE - Commented out
    s.Colors[ImGuiCol_WindowBg] = ImVec4(0.004f, 0.006f, 0.004f, 1.0f);
    s.Colors[ImGuiCol_Border] = ImVec4(0.0f, 1.0f, 0.4f, 0.35f);
    s.Colors[ImGuiCol_Text] = ImVec4(0.0f, 1.0f, 0.4f, 1.0f);
    */

    // BBS COLORS (Retro TTY)
    ImVec4 bbsBlue = ImVec4(0.0f, 0.0f, 0.66f, 1.0f);
    ImVec4 bbsMagenta = ImVec4(1.0f, 0.0f, 1.0f, 1.0f);
    ImVec4 bbsLime = ImVec4(0.0f, 1.0f, 0.0f, 1.0f);
    ImVec4 bbsWhite = ImVec4(1.0f, 1.0f, 1.0f, 1.0f);

    s.Colors[ImGuiCol_WindowBg] = ImVec4(0, 0, 0, 1);
    s.Colors[ImGuiCol_Border] = bbsWhite;
    s.Colors[ImGuiCol_Text] = bbsWhite;
    s.Colors[ImGuiCol_Button] = bbsBlue;
    s.Colors[ImGuiCol_ButtonHovered] = ImVec4(0.0f, 0.0f, 0.8f, 1.0f);
    s.Colors[ImGuiCol_ButtonActive] = bbsBlue;
    s.Colors[ImGuiCol_FrameBg] = ImVec4(0.05f, 0.05f, 0.14f, 1.0f);
    s.Colors[ImGuiCol_FrameBgHovered] = ImVec4(0.08f, 0.08f, 0.24f, 1.0f);
    s.Colors[ImGuiCol_FrameBgActive] = ImVec4(0.10f, 0.10f, 0.30f, 1.0f);
    s.Colors[ImGuiCol_CheckMark] = bbsLime;
    s.Colors[ImGuiCol_TextDisabled] = ImVec4(0.62f, 0.62f, 0.70f, 1.0f);
    s.Colors[ImGuiCol_PopupBg] = ImVec4(0.02f, 0.02f, 0.06f, 1.0f);
    s.Colors[ImGuiCol_ModalWindowDimBg] = ImVec4(0, 0, 0, 0.55f);
    s.Colors[ImGuiCol_ChildBg] = ImVec4(0, 0, 0, 1);
    s.Colors[ImGuiCol_Separator] = bbsWhite;
    s.Colors[ImGuiCol_Header] = bbsBlue;
    s.Colors[ImGuiCol_HeaderHovered] = ImVec4(0, 0, 0.8f, 1);
    s.Colors[ImGuiCol_TitleBg] = bbsBlue;
    s.Colors[ImGuiCol_TitleBgActive] = bbsBlue;
}

std::string BuildWindowTitle(const ChatState& state) {
    char title[256];
    std::snprintf(
        title,
        sizeof(title),
        "~= the river <3>  [%s]  [Nodes: %d]",
        UiStatusLabel(state.GetConnectionState()),
        state.ActiveUserCount());
    return title;
}

void RenderChatUi(ChatClient& client,
                  ChatState& state,
                  ClientUiState& uiState,
                  float width,
                  float height) {
    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(ImVec2(width, height));
    ImGui::Begin(
        "##MAIN",
        nullptr,
        ImGuiWindowFlags_NoTitleBar |
            ImGuiWindowFlags_NoResize |
            ImGuiWindowFlags_NoMove |
            ImGuiWindowFlags_NoScrollbar |
            ImGuiWindowFlags_NoScrollWithMouse |
            ImGuiWindowFlags_NoBringToFrontOnFocus);

    const UiPalette palette{
        ImVec4(0.0f, 0.0f, 0.66f, 1.0f),
        ImVec4(1.0f, 0.0f, 1.0f, 1.0f),
        ImVec4(0.0f, 1.0f, 0.0f, 1.0f),
        ImVec4(1.0f, 1.0f, 1.0f, 1.0f)
    };

    // /clear persistence: restore the saved mark on the first frame, then save
    // it whenever /clear moves it.
    if (!uiState.clearMarkLoaded) {
        state.SetClearedThrough(uiState.clearedThroughTs);
        uiState.clearMarkLoaded = true;
    } else if (state.ClearedThrough() != uiState.clearedThroughTs) {
        uiState.clearedThroughTs = state.ClearedThrough();
        client_settings::SaveClientSettings(uiState);
    }

    RenderHeaderBar(state, uiState, width, palette);
    if (state.IsAuthenticated() && state.GetConnectionState() == ConnState::AUTHENTICATED)
        RenderAuthenticatedUi(client, state, uiState, width, height, palette);
    else
        RenderUnauthenticatedUi(client, state, uiState, width, height, palette);
    RenderFooterBar(width, height);

    ImGui::End();
}
