#include "client/ui_sections.h"

#include <algorithm>
#include <chrono>
#include <functional>
#include <initializer_list>
#include <future>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include "client/app_ui.h"
#include "client/attachment_utils.h"
#include "client/chat_client.h"
#include "client/chat_state.h"
#include "client/client_settings.h"
#include "client/command_processor.h"
#include "client/file_picker.h"
#include "client/image_preview.h"
#include "qrcodegen.hpp"

namespace {

constexpr float kCompactLayoutWidth = 720.0f;

const char* Tr(const ClientUiState& uiState, const char* english, const char* spanish) {
    return uiState.spanishUi ? spanish : english;
}

bool IsCompactLayout(float width) {
    return width < kCompactLayoutWidth;
}

float HeaderHeightForWidth(float width) {
    return IsCompactLayout(width) ? 56.0f : 42.0f;
}

float FooterHeightForWidth(float width) {
    (void)width;
    return 42.0f;
}

float ClampPanelWidth(float width, float desiredWidth) {
    const float maxWidth = width - 32.0f;
    if (maxWidth < 280.0f) return width;
    return desiredWidth < maxWidth ? desiredWidth : maxWidth;
}

constexpr std::size_t kMaxInputHistory = 100;

void ReplaceInputText(ImGuiInputTextCallbackData* data, const std::string& text) {
    data->DeleteChars(0, data->BufTextLen);
    data->InsertChars(0, text.c_str());
    data->CursorPos = data->BufTextLen;
    data->SelectionStart = data->SelectionEnd = data->CursorPos;
}

void HandleHistoryNavigation(ImGuiInputTextCallbackData* data, ClientUiState& uiState) {
    if (uiState.inputHistory.empty()) return;
    const int count = static_cast<int>(uiState.inputHistory.size());
    const int previous = uiState.historyPos;
    if (data->EventKey == ImGuiKey_UpArrow) {
        if (uiState.historyPos == -1) {
            uiState.historyDraft.assign(data->Buf, static_cast<std::size_t>(data->BufTextLen));
            uiState.historyPos = count - 1;
        } else if (uiState.historyPos > 0) {
            --uiState.historyPos;
        }
    } else if (data->EventKey == ImGuiKey_DownArrow) {
        if (uiState.historyPos != -1 && ++uiState.historyPos >= count) uiState.historyPos = -1;
    }
    if (previous == uiState.historyPos) return;
    ReplaceInputText(data,
                     uiState.historyPos == -1 ? uiState.historyDraft
                                              : uiState.inputHistory[static_cast<std::size_t>(uiState.historyPos)]);
}

void HandleNicknameCompletion(ImGuiInputTextCallbackData* data, const ClientUiState& uiState) {
    int wordStart = data->CursorPos;
    while (wordStart > 0) {
        const char c = data->Buf[wordStart - 1];
        if (c == ' ' || c == '\t' || c == ',' || c == ';') break;
        --wordStart;
    }
    const std::string prefix(data->Buf + wordStart, static_cast<std::size_t>(data->CursorPos - wordStart));
    if (prefix.empty()) return;

    auto toLower = [](std::string value) {
        for (char& c : value) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return value;
    };
    const std::string lowerPrefix = toLower(prefix);
    std::vector<std::string> matches;
    for (const auto& candidate : uiState.completionCandidates) {
        if (toLower(candidate).rfind(lowerPrefix, 0) == 0) matches.push_back(candidate);
    }
    if (matches.empty()) return;

    std::string completion = matches.front();
    if (matches.size() > 1) {
        // Complete up to the longest common prefix of every match.
        std::size_t common = completion.size();
        for (const auto& match : matches) {
            std::size_t i = 0;
            while (i < common && i < match.size() &&
                   std::tolower(static_cast<unsigned char>(match[i])) ==
                       std::tolower(static_cast<unsigned char>(completion[i]))) {
                ++i;
            }
            common = i;
        }
        completion.resize(common);
        if (completion.size() <= prefix.size()) return;
    } else {
        completion += (wordStart == 0) ? ": " : " ";
    }
    data->DeleteChars(wordStart, data->CursorPos - wordStart);
    data->InsertChars(wordStart, completion.c_str());
}

int CommandInputCallback(ImGuiInputTextCallbackData* data) {
    ClientUiState* uiState = static_cast<ClientUiState*>(data->UserData);
    if (uiState != nullptr) {
        if (data->EventFlag == ImGuiInputTextFlags_CallbackHistory) {
            HandleHistoryNavigation(data, *uiState);
            return 0;
        }
        if (data->EventFlag == ImGuiInputTextFlags_CallbackCompletion) {
            HandleNicknameCompletion(data, *uiState);
            return 0;
        }
    }
    if (uiState != nullptr && uiState->focusComposer && data->EventFlag == ImGuiInputTextFlags_CallbackAlways) {
        // Text injected from a menu (e.g. "/msg user "): place the caret at the end, unselected.
        data->CursorPos = data->BufTextLen;
        data->SelectionStart = data->SelectionEnd = data->CursorPos;
        uiState->focusComposer = false;
    }
    // ImGui pastes on exactly Ctrl+V and Shift+Insert. Ctrl+Shift+V (the
    // terminal habit) is not one of them, so only that combination is pasted
    // here; also handling Ctrl+V pasted the clipboard twice.
    const ImGuiIO& io = ImGui::GetIO();
    if (data->EventFlag == ImGuiInputTextFlags_CallbackAlways && io.KeyCtrl && io.KeyShift && !io.KeyAlt &&
        ImGui::IsKeyPressed(ImGuiKey_V, false)) {
        const char* clipboard = ImGui::GetClipboardText();
        if (clipboard != nullptr && clipboard[0] != '\0') data->InsertChars(data->CursorPos, clipboard);
    }
    return 0;
}

std::string TrimCopy(const char* value) {
    std::string text = value ? value : "";
    const std::size_t start = text.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    const std::size_t end = text.find_last_not_of(" \t\r\n");
    return text.substr(start, end - start + 1);
}

void DrawInfoBand(const char* label, const std::string& value, const ImVec4& color) {
    // Height follows the wrapped text (a fixed estimate clipped the last line).
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(color.x * 0.12f, color.y * 0.12f, color.z * 0.12f, 0.95f));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(10.0f, 8.0f));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(6.0f, 3.0f));
    ImGui::BeginChild(label, ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY | ImGuiChildFlags_AlwaysUseWindowPadding,
                      ImGuiWindowFlags_NoScrollbar);
    ImGui::SetWindowFontScale(0.82f);
    ImGui::TextColored(color, "%s", label);
    ImGui::TextWrapped("%s", value.c_str());
    ImGui::SetWindowFontScale(1.0f);
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();
}

void DrawErrorBanner(const std::string& error) {
    if (error.empty()) return;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.24f, 0.03f, 0.02f, 0.96f));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(10.0f, 8.0f));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(6.0f, 3.0f));
    ImGui::BeginChild("##error_banner", ImVec2(0, 0),
                      ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY | ImGuiChildFlags_AlwaysUseWindowPadding,
                      ImGuiWindowFlags_NoScrollbar);
    ImGui::SetWindowFontScale(0.82f);
    ImGui::TextColored(ImVec4(1.0f, 0.45f, 0.32f, 1.0f), "ERROR");
    ImGui::TextWrapped("%s", error.c_str());
    ImGui::SetWindowFontScale(1.0f);
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();
}

const char* UiStatusLabelForLanguage(ConnState state, bool spanish) {
    if (!spanish) return UiStatusLabel(state);
    switch (state) {
        case ConnState::DISCONNECTED: return "SIN CONEXION";
        case ConnState::CONNECTING: return "NEGOCIANDO TOR";
        case ConnState::TOR_READY: return "TOR LISTO";
        case ConnState::AUTHENTICATING: return "AUTENTICANDO";
        case ConnState::FIRST_LOGIN_REQUIRED: return "PRIMER ACCESO";
        case ConnState::UPDATING_CREDENTIALS: return "ACTUALIZANDO";
        case ConnState::RECONNECTING: return "RECONECTANDO";
        case ConnState::AUTHENTICATED: return "SEGURO";
        case ConnState::TWO_FACTOR_REQUIRED: return "SEGUNDO FACTOR";
    }
    return "DESCONOCIDO";
}

void RenderConnectionScreen(ChatState& state,
                            const ClientUiState& uiState,
                            float width,
                            float height,
                            ConnState connState,
                            const UiPalette& palette) {
    const std::string statusDetail = state.StatusDetail(uiState.spanishUi);
    const float t = static_cast<float>(ImGui::GetTime());
    const bool compactLayout = IsCompactLayout(width);
    ImGui::SetCursorPos(ImVec2(0, 0));
    ImGui::BeginChild("##IntroAnim", ImVec2(width, height), false,
                      ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoInputs | ImGuiWindowFlags_NoBackground);

    const int yStep = compactLayout ? 32 : 24;
    const int xStep = compactLayout ? 44 : 32;
    const float noiseThreshold = compactLayout ? 0.48f : 0.35f;
    for (int y = 0; y < static_cast<int>(height); y += yStep) {
        for (int x = 0; x < static_cast<int>(width); x += xStep) {
            const float noise = std::sin(x * 0.05f + t * 2.5f) * std::cos(y * 0.05f - t * 1.8f);
            if (noise > noiseThreshold) {
                ImGui::SetCursorPos(ImVec2(static_cast<float>(x), static_cast<float>(y)));
                const ImVec4 blockCol =
                    (std::sin(t * 12.0f + x) > 0) ? ImVec4(0.8f, 0.0f, 0.0f, 0.35f) : ImVec4(0.0f, 0.8f, 0.4f, 0.35f);
                ImGui::TextColored(blockCol, "█");
            }
        }
    }
    ImGui::EndChild();

    const float panelWidth = ClampPanelWidth(width, 500.0f);
    ImGui::SetCursorPos(ImVec2((width - panelWidth) * 0.5f, height * 0.5f - 70.0f));
    ImGui::BeginChild("##ConnectingPanel", ImVec2(panelWidth, 160), true);
    ImGui::TextColored(palette.bbsLime, "%s: %s",
                       Tr(uiState, "UPLINK STATUS", "ESTADO DEL ENLACE"),
                       UiStatusLabelForLanguage(connState, uiState.spanishUi));
    ImGui::Separator();
    ImGui::TextWrapped("%s", statusDetail.c_str());
    ImGui::EndChild();
}

// ---- Access screens (login, first access, second factor) ----------------------
// One framed panel that grows with its content, a label column so every field
// starts at the same x, full-width inputs and one primary action.

constexpr ImGuiChildFlags kPanelFlags =
    ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY | ImGuiChildFlags_AlwaysUseWindowPadding;

void BeginAccessPanel(const char* id, float width, float height, float panelWidth, float expectedHeight) {
    const float top = std::max(HeaderHeightForWidth(width) + 16.0f, (height - expectedHeight) * 0.42f);
    ImGui::SetCursorPos(ImVec2((width - panelWidth) * 0.5f, top));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(18.0f, 16.0f));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(8.0f, 9.0f));
    // Framed inputs here only: on black they are otherwise invisible.
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
    ImGui::BeginChild(id, ImVec2(panelWidth, 0.0f), kPanelFlags, ImGuiWindowFlags_NoScrollbar);
}

void EndAccessPanel() {
    ImGui::EndChild();
    ImGui::PopStyleVar(3);
}

void PanelTitle(const char* text, const ImVec4& color) {
    ImGui::TextColored(color, "%s", text);
    ImGui::Separator();
}

float LabelColumnWidth(std::initializer_list<const char*> labels) {
    float widest = 0.0f;
    for (const char* label : labels) widest = std::max(widest, ImGui::CalcTextSize(label).x);
    return widest + 14.0f;
}

bool LabeledInput(const char* label, float labelWidth, const char* id, char* buffer, std::size_t size,
                  ImGuiInputTextFlags flags) {
    const float rowStartX = ImGui::GetCursorPosX();  // includes the panel padding
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted(label);
    ImGui::SameLine(rowStartX + labelWidth);
    ImGui::SetNextItemWidth(-FLT_MIN);
    return ImGui::InputText(id, buffer, size, flags);
}

bool PrimaryButton(const char* label, bool enabled, float height) {
    if (!enabled) ImGui::BeginDisabled();
    const bool pressed = ImGui::Button(label, ImVec2(-FLT_MIN, height));
    if (!enabled) ImGui::EndDisabled();
    return pressed && enabled;
}

// Low-emphasis action (e.g. Cancel): outlined, no fill.
bool SecondaryButton(const char* label) {
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(1, 1, 1, 0.08f));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
    const bool pressed = ImGui::Button(label, ImVec2(-FLT_MIN, 0));
    ImGui::PopStyleVar();
    ImGui::PopStyleColor(2);
    return pressed;
}

void PanelStatus(const ClientUiState& uiState, const std::string& statusDetail, ConnState connState,
                 const std::string& lastError) {
    ImGui::Spacing();
    DrawInfoBand(Tr(uiState, "UPLINK STATUS", "ESTADO DEL ENLACE"), statusDetail, UiStatusColor(connState));
    DrawErrorBanner(lastError);
}

void RenderCredentialChangeScreen(ChatClient& client,
                                  ChatState& state,
                                  ClientUiState& uiState,
                                  float width,
                                  float height,
                                  ConnState connState,
                                  const UiPalette& palette) {
    const bool credentialPending = state.IsCredentialChangePending();
    const float buttonHeight = IsCompactLayout(width) ? 46.0f : 38.0f;
    BeginAccessPanel("##FirstLoginPanel", width, height, ClampPanelWidth(width, 480.0f), 300.0f);
    PanelTitle(Tr(uiState, "FIRST ACCESS // REQUIRED UPDATE", "PRIMER ACCESO // CAMBIO OBLIGATORIO"), palette.bbsMagenta);
    ImGui::TextWrapped("%s", Tr(uiState, "Choose your user name and a password of at least 12 characters.",
                                "Elige tu nombre de usuario y una clave de al menos 12 caracteres."));

    const char* userLabel = Tr(uiState, "NEW USER", "NUEVO USUARIO");
    const char* passLabel = Tr(uiState, "NEW PASSWORD", "NUEVA CLAVE");
    const float labelWidth = LabelColumnWidth({userLabel, passLabel});
    const bool focusNewPass =
        LabeledInput(userLabel, labelWidth, "##NEW_ID", uiState.newUser, sizeof(uiState.newUser), ImGuiInputTextFlags_EnterReturnsTrue);
    if (focusNewPass) ImGui::SetKeyboardFocusHere();
    bool submit = LabeledInput(passLabel, labelWidth, "##NEW_PW", uiState.newPass, sizeof(uiState.newPass),
                               ImGuiInputTextFlags_Password | ImGuiInputTextFlags_EnterReturnsTrue);

    const std::string newUser = TrimCopy(uiState.newUser);
    const std::string newPass = TrimCopy(uiState.newPass);
    const bool canSubmit = !newUser.empty() && !newPass.empty() && !credentialPending;
    submit |= PrimaryButton(Tr(uiState, "UPDATE CREDENTIALS", "ACTUALIZAR CREDENCIALES"), canSubmit, buttonHeight);
    if (submit && canSubmit) client.SendFirstLoginChange(newUser, newPass);

    PanelStatus(uiState, state.StatusDetail(uiState.spanishUi), connState, state.LastError(uiState.spanishUi));
    EndAccessPanel();
}

void RenderLoginScreen(ChatClient& client,
                       ChatState& state,
                       ClientUiState& uiState,
                       float width,
                       float height,
                       ConnState connState,
                       const UiPalette& palette) {
    const bool authPending = state.IsAuthActionPending();
    const float buttonHeight = IsCompactLayout(width) ? 46.0f : 38.0f;
    // Shown once the server refused this device: the admin's /newdevice code.
    const bool askEnrollCode = state.NeedsEnrollmentCode();
    BeginAccessPanel("##AccessPanel", width, height, ClampPanelWidth(width, 440.0f), askEnrollCode ? 330.0f : 250.0f);
    PanelTitle(Tr(uiState, "CHARON SUITE // ACCESS TERMINAL", "CHARON SUITE // TERMINAL DE ACCESO"), palette.bbsMagenta);

    const char* userLabel = Tr(uiState, "USER", "USUARIO");
    const char* passLabel = Tr(uiState, "PASSWORD", "CLAVE");
    const char* codeLabel = Tr(uiState, "DEVICE CODE", "CODIGO DE ALTA");
    const float labelWidth =
        askEnrollCode ? LabelColumnWidth({userLabel, passLabel, codeLabel}) : LabelColumnWidth({userLabel, passLabel});
    const bool focusLoginPass =
        LabeledInput(userLabel, labelWidth, "##ID", uiState.user, sizeof(uiState.user), ImGuiInputTextFlags_EnterReturnsTrue);
    if (focusLoginPass) ImGui::SetKeyboardFocusHere();
    bool submitLogin = LabeledInput(passLabel, labelWidth, "##PW", uiState.pass, sizeof(uiState.pass),
                                    ImGuiInputTextFlags_Password | ImGuiInputTextFlags_EnterReturnsTrue);
    if (askEnrollCode) {
        submitLogin |= LabeledInput(codeLabel, labelWidth, "##ENROLL", uiState.enrollCode, sizeof(uiState.enrollCode),
                                    ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_CharsNoBlank);
        ImGui::TextDisabled("%s", Tr(uiState, "Ask the admin for it (/newdevice).", "Pideselo al admin (/newdevice)."));
    }

    const std::string user = TrimCopy(uiState.user);
    const std::string pass = TrimCopy(uiState.pass);
    const bool canSubmit = !user.empty() && !pass.empty() && !authPending;
    submitLogin |= PrimaryButton(Tr(uiState, "ESTABLISH UPLINK", "ESTABLECER ENLACE"), canSubmit, buttonHeight);

    if (submitLogin && canSubmit) {
        // The code goes with this login only; the field is cleared either way.
        const std::string enrollCode = askEnrollCode ? TrimCopy(uiState.enrollCode) : std::string();
        std::memset(uiState.enrollCode, 0, sizeof(uiState.enrollCode));
        if (client.SetPendingEnrollmentCode(enrollCode)) {
            client.SendLogin(user, pass);
        } else {
            state.SetLastError(UiText("Invalid enrollment code (expected xxxxx-xxxxx).",
                                      "Codigo de alta invalido (formato xxxxx-xxxxx)."));
        }
    }

    PanelStatus(uiState, state.StatusDetail(uiState.spanishUi), connState, state.LastError(uiState.spanishUi));
    EndAccessPanel();
}

void RenderTwoFactorScreen(ChatClient& client,
                           ChatState& state,
                           ClientUiState& uiState,
                           float width,
                           float height,
                           ConnState connState,
                           const UiPalette& palette) {
    const bool pending = state.IsAuthActionPending();
    const float buttonHeight = IsCompactLayout(width) ? 46.0f : 38.0f;
    BeginAccessPanel("##TwoFactorPanel", width, height, ClampPanelWidth(width, 440.0f), 280.0f);
    PanelTitle(Tr(uiState, "SECOND FACTOR // VERIFICATION", "SEGUNDO FACTOR // VERIFICACION"), palette.bbsMagenta);
    ImGui::TextWrapped("%s", uiState.totpUseBackup
                                 ? Tr(uiState, "Type a backup code (xxxxx-xxxxx).", "Escribe un codigo de respaldo (xxxxx-xxxxx).")
                                 : Tr(uiState, "Type the 6-digit code from your authenticator app.",
                                      "Escribe el codigo de 6 digitos de tu app de autenticacion."));

    const char* codeLabel = Tr(uiState, "CODE", "CODIGO");
    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    bool submit = LabeledInput(codeLabel, LabelColumnWidth({codeLabel}), "##TOTP", uiState.totpCode,
                               sizeof(uiState.totpCode), ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_CharsNoBlank);
    ImGui::Checkbox(Tr(uiState, "Use a backup code", "Usar un codigo de respaldo"), &uiState.totpUseBackup);

    const std::string code = TrimCopy(uiState.totpCode);
    const bool canSubmit = !code.empty() && !pending;
    submit |= PrimaryButton(Tr(uiState, "VERIFY", "VERIFICAR"), canSubmit, buttonHeight);
    if (submit && canSubmit) {
        client.SendTotpCode(code, uiState.totpUseBackup);
        std::memset(uiState.totpCode, 0, sizeof(uiState.totpCode));
    }
    if (SecondaryButton(Tr(uiState, "Cancel", "Cancelar"))) client.Logout();

    PanelStatus(uiState, state.StatusDetail(uiState.spanishUi), connState, state.LastError(uiState.spanishUi));
    EndAccessPanel();
}

// Draws `text` as a QR code (black modules on a white quiet zone) at the cursor.
void DrawQrCode(const std::string& text, float maxSide) {
    qrcodegen::QrCode qr = qrcodegen::QrCode::encodeText(text.c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
    const int modules = qr.getSize();
    const int quiet = 4;  // modules of white border, required by scanners
    const float cell = std::floor(maxSide / static_cast<float>(modules + 2 * quiet));
    const float side = cell * static_cast<float>(modules + 2 * quiet);
    const ImVec2 origin = ImGui::GetCursorScreenPos();
    ImDrawList* draw = ImGui::GetWindowDrawList();
    draw->AddRectFilled(origin, ImVec2(origin.x + side, origin.y + side), IM_COL32(255, 255, 255, 255));
    for (int y = 0; y < modules; ++y) {
        for (int x = 0; x < modules; ++x) {
            if (!qr.getModule(x, y)) continue;
            const ImVec2 a(origin.x + (x + quiet) * cell, origin.y + (y + quiet) * cell);
            draw->AddRectFilled(a, ImVec2(a.x + cell, a.y + cell), IM_COL32(0, 0, 0, 255));
        }
    }
    ImGui::Dummy(ImVec2(side, side));
}

void RenderTwoFactorSetupModal(ChatClient& client, ChatState& state, ClientUiState& uiState) {
    const TwoFactorSetup setup = state.GetTwoFactorSetup();
    if (!setup.active) return;
    if (!ImGui::IsPopupOpen("##TwoFactorSetup")) ImGui::OpenPopup("##TwoFactorSetup");
    bool keepOpen = true;
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
    const bool modalOpen = ImGui::BeginPopupModal("##TwoFactorSetup", &keepOpen, ImGuiWindowFlags_AlwaysAutoResize);
    ImGui::PopStyleVar();
    if (modalOpen) {
        ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
        if (setup.backupCodes.empty()) {
            ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.45f, 1.0f), "%s",
                               Tr(uiState, "ENABLE TWO-FACTOR AUTHENTICATION", "ACTIVAR AUTENTICACION EN DOS PASOS"));
            ImGui::Separator();
            ImGui::TextWrapped("%s", Tr(uiState, "Scan with your authenticator app.", "Escanealo con tu app de autenticacion."));
            const ImVec2 display = ImGui::GetIO().DisplaySize;
            DrawQrCode(setup.provisioningUri, std::min(280.0f, std::min(display.x, display.y) * 0.45f));
            ImGui::TextColored(ImVec4(0.99f, 0.85f, 0.20f, 1.0f), "%s", setup.secretBase32.c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton(Tr(uiState, "Copy", "Copiar"))) ImGui::SetClipboardText(setup.secretBase32.c_str());
            ImGui::Spacing();
            ImGui::TextWrapped("%s", Tr(uiState, "6-digit code:", "Codigo de 6 digitos:"));
            bool confirm = ImGui::InputText("##TOTP_CONFIRM", uiState.totpConfirm, sizeof(uiState.totpConfirm),
                                            ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_CharsDecimal);
            ImGui::SameLine();
            confirm |= ImGui::Button(Tr(uiState, "Confirm", "Confirmar"));
            if (confirm && std::strlen(uiState.totpConfirm) == 6) {
                client.ConfirmTotpSetup(uiState.totpConfirm);
                std::memset(uiState.totpConfirm, 0, sizeof(uiState.totpConfirm));
            }
            const std::string lastError = state.LastError(uiState.spanishUi);
            if (!lastError.empty()) ImGui::TextColored(ImVec4(1.0f, 0.45f, 0.32f, 1.0f), "%s", lastError.c_str());
        } else {
            ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.45f, 1.0f), "%s",
                               Tr(uiState, "2FA ENABLED // BACKUP CODES", "2FA ACTIVADA // CODIGOS DE RESPALDO"));
            ImGui::Separator();
            ImGui::TextWrapped("%s", Tr(uiState, "One use each. Not shown again.", "Un uso cada uno. No se vuelven a mostrar."));
            std::string all;
            for (const std::string& code : setup.backupCodes) {
                ImGui::TextColored(ImVec4(0.99f, 0.85f, 0.20f, 1.0f), "  %s", code.c_str());
                all += code + "\n";
            }
            if (ImGui::Button(Tr(uiState, "Copy all", "Copiar todos"))) ImGui::SetClipboardText(all.c_str());
            ImGui::SameLine();
            if (ImGui::Button(Tr(uiState, "I saved them", "Ya los guarde"))) keepOpen = false;
        }
        ImGui::PopStyleVar();
        ImGui::EndPopup();
    }
    if (!keepOpen) {
        state.ClearTwoFactorSetup();
        std::memset(uiState.totpConfirm, 0, sizeof(uiState.totpConfirm));
    }
}

bool RenderAttachmentLine(const LogEntry& entry, bool isMe, const UiPalette& palette) {
    const ImVec4 titleColor = isMe ? palette.bbsMagenta : palette.bbsLime;
    const std::string label =
        "<" + entry.user + "> [" + AttachmentKindToLabel(entry.attachment.kind) + "] " +
        entry.attachment.displayName + " (" + FormatAttachmentSize(entry.attachment.sizeBytes) + ")";
    ImGui::PushStyleColor(ImGuiCol_Text, titleColor);
    const bool clicked = ImGui::Selectable(
        (label + "##att_" + entry.user + "_" + entry.attachment.id).c_str(),
        false,
        ImGuiSelectableFlags_AllowDoubleClick);
    ImGui::PopStyleColor();
    return clicked;
}

// One feed line, wrapped to the available width (long lines used to run off
// the right edge). The selectable covers the wrapped block, so click, double
// click and the right-click "Copy" menu still work; text is drawn only when
// the block is on screen.
bool RenderCopyableLine(const std::string& id, const std::string& text, const ImVec4& color) {
    const ImVec4 hoverColor(color.x * 0.18f, color.y * 0.18f, color.z * 0.18f, 0.60f);
    const ImVec4 activeColor(color.x * 0.28f, color.y * 0.28f, color.z * 0.28f, 0.85f);
    const float wrapWidth = std::max(40.0f, ImGui::GetContentRegionAvail().x);
    const ImVec2 textSize = ImGui::CalcTextSize(text.c_str(), nullptr, false, wrapWidth);
    const ImVec2 origin = ImGui::GetCursorScreenPos();

    ImGui::PushStyleColor(ImGuiCol_Header, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_HeaderHovered, hoverColor);
    ImGui::PushStyleColor(ImGuiCol_HeaderActive, activeColor);
    const bool clicked = ImGui::Selectable(("##" + id).c_str(), false, ImGuiSelectableFlags_AllowDoubleClick,
                                           ImVec2(wrapWidth, textSize.y));
    ImGui::PopStyleColor(3);
    if (ImGui::IsItemVisible()) {
        ImGui::GetWindowDrawList()->AddText(ImGui::GetFont(), ImGui::GetFontSize(), origin, ImGui::GetColorU32(color),
                                            text.c_str(), nullptr, wrapWidth);
    }

    if (ImGui::BeginPopupContextItem((id + "_menu").c_str())) {
        if (ImGui::Selectable("Copy")) ImGui::SetClipboardText(text.c_str());
        ImGui::EndPopup();
    }
    return clicked;
}

void RenderUserContextMenu(ClientUiState& uiState, const std::string& user, bool isMe) {
    const std::string popupId = "##user_menu_" + user;
    if (!ImGui::IsItemHovered() && !ImGui::IsPopupOpen(popupId.c_str())) return;
    if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) ImGui::OpenPopup(popupId.c_str());
    if (ImGui::BeginPopup(popupId.c_str())) {
        if (!isMe && ImGui::Selectable(Tr(uiState, "Private message", "Mensaje privado"))) {
            std::snprintf(uiState.input, sizeof(uiState.input), "/msg %s ", user.c_str());
            uiState.focusComposer = true;
        }
        if (ImGui::Selectable(Tr(uiState, "Copy name", "Copiar nombre"))) ImGui::SetClipboardText(user.c_str());
        ImGui::EndPopup();
    }
}

// Native file dialogs (zenity, kdialog, GetOpenFileName...) block until the
// user closes them. Run them off the UI thread so the window keeps repainting
// (otherwise the desktop reports the client as "not responding"); the result
// is applied on the UI thread by PollFileDialogs().
struct DialogResult {
    bool ok = false;
    std::string path;
    AttachmentDraft draft;
    std::string error;
};
struct PendingDialog {
    std::future<DialogResult> result;
    std::function<void(DialogResult&)> apply;
};
std::vector<PendingDialog>& PendingDialogs() {
    static std::vector<PendingDialog> dialogs;  // UI thread only
    return dialogs;
}
// One native dialog at a time; a second request while one is open is ignored.
void RunFileDialog(std::function<DialogResult()> work, std::function<void(DialogResult&)> apply) {
    if (!PendingDialogs().empty()) return;
    PendingDialogs().push_back(PendingDialog{std::async(std::launch::async, std::move(work)), std::move(apply)});
}
void PollFileDialogs() {
    auto& dialogs = PendingDialogs();
    for (auto it = dialogs.begin(); it != dialogs.end();) {
        if (it->result.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
            ++it;
            continue;
        }
        DialogResult result = it->result.get();
        auto apply = std::move(it->apply);
        it = dialogs.erase(it);
        apply(result);
    }
}
DialogResult PickSavePathBlocking(const AttachmentPayload& attachment) {
    DialogResult r;
    r.ok = PickAttachmentSavePath(attachment, r.path, r.error);
    return r;
}

void FinishAttach(ChatClient& client, ChatState& state, ClientUiState& uiState, DialogResult& picked) {
    if (!picked.ok) {
        if (!picked.error.empty()) {
            uiState.attachPickerError = picked.error;
            uiState.attachPickerOpen = true;
        }
        return;
    }
    const AttachmentDraft& draft = picked.draft;

    const std::string currentIdentity = state.CurrentIdentity();
    if (currentIdentity.empty()) {
        uiState.attachPickerError = Tr(uiState,
                                       "No authenticated identity is available for attachments.",
                                       "No hay identidad autenticada para adjuntar archivos.");
        uiState.attachPickerOpen = true;
        return;
    }
    if (!client.SendAttachment(currentIdentity, draft)) {
        uiState.attachPickerError = state.LastError(uiState.spanishUi).empty()
            ? Tr(uiState,
                 "The selected attachment could not be sent.",
                 "No se pudo enviar el adjunto seleccionado.")
            : state.LastError(uiState.spanishUi);
        uiState.attachPickerOpen = true;
    }
}

void HandleAttachButton(ChatClient& client, ChatState& state, ClientUiState& uiState) {
    uiState.attachPickerError.clear();
    RunFileDialog(
        [] {
            DialogResult r;
            r.ok = PickAttachmentFile(r.draft, r.error);
            return r;
        },
        [&client, &state, &uiState](DialogResult& r) { FinishAttach(client, state, uiState, r); });
}

void ResetAttachPicker(ClientUiState& uiState) {
    uiState.attachPickerOpen = false;
    uiState.attachPickerError.clear();
    std::memset(uiState.attachPath, 0, sizeof(uiState.attachPath));
}

void RenderAttachPickerModal(ChatClient& client, ChatState& state, ClientUiState& uiState) {
    (void)client;
    (void)state;
    if (!uiState.attachPickerOpen) return;

    if (!ImGui::IsPopupOpen("##AttachPicker")) ImGui::OpenPopup("##AttachPicker");
    bool keepOpen = true;
    if (ImGui::BeginPopupModal("##AttachPicker", &keepOpen, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::Text("%s", Tr(uiState, "Attachment unavailable", "Adjunto no disponible"));
        ImGui::Separator();
        ImGui::TextWrapped("%s", uiState.attachPickerError.c_str());
        ImGui::Spacing();
        if (ImGui::Button(Tr(uiState, "OK", "Aceptar"), ImVec2(110, 0))) keepOpen = false;

        ImGui::EndPopup();
    }

    if (!keepOpen) ResetAttachPicker(uiState);
}

void ResetAttachmentModal(ClientUiState& uiState) {
    uiState.attachmentModalOpen = false;
    uiState.attachmentModalOwner.clear();
    uiState.attachmentModalId.clear();
    uiState.attachmentModalError.clear();
    uiState.attachmentModalLoading = false;
    ReleaseImagePreviewTexture(uiState.attachmentPreviewTexture);
    uiState.attachmentTextLoaded = false;
    uiState.attachmentTextTruncated = false;
    uiState.attachmentText.clear();
}

constexpr std::size_t kMaxTextPreviewBytes = 256 * 1024;

bool IsTextAttachment(const AttachmentPayload& attachment) {
    return attachment.kind == AttachmentKind::File && IsTextPreviewable(attachment.displayName);
}

bool IsAudioAttachment(const AttachmentPayload& attachment) {
    return attachment.kind == AttachmentKind::File && IsAudioFile(attachment.displayName);
}

// Attachments that get the preview window instead of going straight to Save As.
bool HasPreviewWindow(const AttachmentPayload& attachment) {
    return attachment.kind != AttachmentKind::File || IsTextAttachment(attachment) || IsAudioAttachment(attachment);
}

// Only our own offers, or received images/videos with a matching allowlisted
// extension, may be handed to the system shell: the kind and name of a
// received file are chosen by its sender.
bool CanOpenWithShell(const ChatState& state, const AttachmentPayload& attachment) {
    if (attachment.localPath.empty()) return false;
    if (attachment.ownerUser == state.CurrentIdentity()) return true;
    return IsAttachmentSafeToOpen(attachment.kind, attachment.localPath);
}

void CopyReceivedAttachmentAs(ChatState& state, const AttachmentPayload& attachment) {
    state.AddSystemLog("SYSTEM: [!] " + attachment.displayName +
                       " no se abre desde el chat (tipo o extension no permitidos). Guardalo y revisalo antes de ejecutarlo.");
    RunFileDialog([attachment] { return PickSavePathBlocking(attachment); },
                  [&state, attachment](DialogResult& r) {
                      if (!r.ok) {
                          if (!r.error.empty()) state.AddSystemLog("SYSTEM: " + r.error);
                          return;
                      }
                      std::string copyError;
                      if (!CopyFileBinary(attachment.localPath, r.path, copyError)) {
                          state.AddSystemLog("SYSTEM: " + copyError);
                      } else {
                          state.AddSystemLog("SYSTEM: Attachment saved to " + r.path);
                      }
                  });
}

void SaveAttachmentAs(ChatClient& client, ChatState& state, const AttachmentPayload& attachment) {
    if (!attachment.localPath.empty()) {
        if (!CanOpenWithShell(state, attachment)) {
            CopyReceivedAttachmentAs(state, attachment);
            return;
        }
        if (!OpenPathWithShell(attachment.localPath))
            state.AddSystemLog("SYSTEM: Could not open the local file.");
        return;
    }

    RunFileDialog([attachment] { return PickSavePathBlocking(attachment); },
                  [&client, &state, attachment](DialogResult& r) {
                      if (!r.ok) {
                          if (!r.error.empty()) state.AddSystemLog("SYSTEM: " + r.error);
                          return;
                      }
                      if (!client.RequestAttachment(attachment, r.path, "save"))
                          state.AddSystemLog("SYSTEM: Could not request the attachment.");
                  });
}

void OpenAttachmentModal(ChatClient& client,
                         ChatState& state,
                         ClientUiState& uiState,
                         const AttachmentPayload& attachment) {
    (void)client;
    uiState.attachmentModalOpen = true;
    uiState.attachmentModalOwner = attachment.ownerUser;
    uiState.attachmentModalId = attachment.id;
    uiState.attachmentModalError.clear();
    uiState.attachmentModalLoading = false;
    ReleaseImagePreviewTexture(uiState.attachmentPreviewTexture);
    uiState.attachmentTextLoaded = false;
    uiState.attachmentTextTruncated = false;
    uiState.attachmentText.clear();
}

void HandleAttachmentClick(ChatClient& client,
                           ChatState& state,
                           ClientUiState& uiState,
                           const AttachmentPayload& attachment) {
    if (!HasPreviewWindow(attachment)) {
        SaveAttachmentAs(client, state, attachment);
        return;
    }
    OpenAttachmentModal(client, state, uiState, attachment);
}

void RenderAttachmentModal(ChatClient& client, ChatState& state, ClientUiState& uiState) {
    if (!uiState.attachmentModalOpen) return;

    AttachmentPayload attachment;
    if (!state.FindAttachment(uiState.attachmentModalOwner, uiState.attachmentModalId, attachment)) {
        ResetAttachmentModal(uiState);
        return;
    }

    if (!ImGui::IsPopupOpen("##AttachmentPreview")) ImGui::OpenPopup("##AttachmentPreview");
    bool keepOpen = true;
    if (ImGui::BeginPopupModal("##AttachmentPreview", &keepOpen, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::Text("[%s] %s", AttachmentKindToLabel(attachment.kind).c_str(), attachment.displayName.c_str());
        ImGui::Separator();
        ImGui::Text("%s: %s", Tr(uiState, "Owner", "Dueno"), attachment.ownerUser.c_str());
        ImGui::Text("%s : %s", Tr(uiState, "Type", "Tipo"), attachment.mimeType.c_str());
        ImGui::Text("%s : %s", Tr(uiState, "Size", "Tamano"), FormatAttachmentSize(attachment.sizeBytes).c_str());
        ImGui::Spacing();

        const bool isRemoteAttachment = attachment.localPath.empty() && attachment.ownerUser != state.CurrentIdentity();
        uiState.attachmentModalLoading =
            isRemoteAttachment && attachment.state == AttachmentTransferState::Requested;
        if (uiState.attachmentModalLoading) {
            ImGui::TextColored(ImVec4(0.9f, 0.9f, 0.4f, 1.0f), "%s",
                               Tr(uiState, "Receiving attachment...", "Recibiendo adjunto..."));
        } else if (!uiState.attachmentModalError.empty()) {
            ImGui::TextColored(ImVec4(1.0f, 0.45f, 0.32f, 1.0f), "%s", uiState.attachmentModalError.c_str());
        } else if (isRemoteAttachment) {
            ImGui::TextWrapped("%s",
                               Tr(uiState,
                                  "Attachment metadata received. Download only when you choose Preview or Save As.",
                                  "Metadatos recibidos. La descarga empieza al elegir Previsualizar o Guardar como."));
        } else if (IsTextAttachment(attachment)) {
            // Shown as inert text inside the client; the file is never executed.
            if (!uiState.attachmentTextLoaded) {
                std::string textError;
                if (LoadTextPreview(attachment.localPath, kMaxTextPreviewBytes, uiState.attachmentText,
                                    uiState.attachmentTextTruncated, textError)) {
                    uiState.attachmentTextLoaded = true;
                } else {
                    uiState.attachmentModalError = textError;
                }
            }
            if (uiState.attachmentTextLoaded) {
                if (uiState.attachmentTextTruncated)
                    ImGui::TextColored(ImVec4(0.9f, 0.9f, 0.4f, 1.0f), "%s",
                                       Tr(uiState, "Showing the first 256 KB. Use Save As for the full file.",
                                          "Mostrando los primeros 256 KB. Usa Guardar como para el archivo completo."));
                const ImVec2 display = ImGui::GetIO().DisplaySize;
                const float width = (display.x * 0.80f < 820.0f) ? display.x * 0.80f : 820.0f;
                const float height = (display.y * 0.60f < 520.0f) ? display.y * 0.60f : 520.0f;
                ImGui::InputTextMultiline("##AttachmentText", &uiState.attachmentText[0],
                                          uiState.attachmentText.size() + 1, ImVec2(width, height),
                                          ImGuiInputTextFlags_ReadOnly);
            }
        } else if (attachment.kind == AttachmentKind::Image) {
            std::string previewError;
            if (EnsureImagePreviewTexture(attachment.localPath, uiState.attachmentPreviewTexture, previewError)) {
                const ImVec2 display = ImGui::GetIO().DisplaySize;
                const float maxWidth = (display.x * 0.72f < 720.0f) ? display.x * 0.72f : 720.0f;
                const float maxHeight = (display.y * 0.60f < 480.0f) ? display.y * 0.60f : 480.0f;
                float imageWidth = static_cast<float>(uiState.attachmentPreviewTexture.width);
                float imageHeight = static_cast<float>(uiState.attachmentPreviewTexture.height);
                const float widthScale = maxWidth / imageWidth;
                const float heightScale = maxHeight / imageHeight;
                const float scale = std::min(1.0f, std::min(widthScale, heightScale));
                imageWidth *= scale;
                imageHeight *= scale;
                ImGui::Image((ImTextureID)(intptr_t)(uiState.attachmentPreviewTexture.textureId),
                             ImVec2(imageWidth, imageHeight));
            } else {
                uiState.attachmentModalError = previewError;
            }
        } else if (IsAudioAttachment(attachment) && CanOpenWithShell(state, attachment)) {
            ImGui::TextWrapped("%s",
                               Tr(uiState,
                                  "Audio ready. Use Open to play it with the system player.",
                                  "Audio listo. Usa Abrir para reproducirlo con el reproductor del sistema."));
        } else if (CanOpenWithShell(state, attachment)) {
            ImGui::TextWrapped("%s",
                               Tr(uiState,
                                  "Video ready. Use Open to launch it with the system player.",
                                  "Video listo. Usa Abrir para iniciarlo con el reproductor del sistema."));
        } else {
            ImGui::TextWrapped("%s",
                               Tr(uiState,
                                  "This file does not have an allowed video extension and will not be opened. Use Save As.",
                                  "Este archivo no tiene una extension de video permitida y no se abrira. Usa Guardar como."));
        }

        ImGui::Spacing();
        if (isRemoteAttachment && HasPreviewWindow(attachment)) {
            if (ImGui::Button(Tr(uiState, "Preview", "Previsualizar"), ImVec2(110, 0))) {
                const std::string previewPath =
                    BuildAttachmentCachePath(attachment.ownerUser, attachment.id, attachment.displayName);
                if (!client.RequestAttachment(attachment, previewPath, "preview"))
                    uiState.attachmentModalError = state.LastError(uiState.spanishUi).empty()
                        ? Tr(uiState,
                             "Could not request the preview.",
                             "No se pudo solicitar la previsualizacion.")
                        : state.LastError(uiState.spanishUi);
            }
            ImGui::SameLine();
        }
        if ((attachment.kind != AttachmentKind::File || IsAudioAttachment(attachment)) &&
            CanOpenWithShell(state, attachment)) {
            if (ImGui::Button(Tr(uiState, "Open", "Abrir"), ImVec2(110, 0))) {
                if (!OpenPathWithShell(attachment.localPath))
                    uiState.attachmentModalError =
                        attachment.kind == AttachmentKind::Image
                            ? Tr(uiState, "Could not open the image.", "No se pudo abrir la imagen.")
                        : IsAudioAttachment(attachment)
                            ? Tr(uiState, "Could not open the audio.", "No se pudo abrir el audio.")
                            : Tr(uiState, "Could not open the video.", "No se pudo abrir el video.");
            }
            ImGui::SameLine();
        }
        if (!attachment.localPath.empty()) {
            if (ImGui::Button(Tr(uiState, "Save As...", "Guardar como..."), ImVec2(110, 0))) {
                RunFileDialog([attachment] { return PickSavePathBlocking(attachment); },
                              [&state, &uiState, attachment](DialogResult& r) {
                                  if (!r.ok) {
                                      if (!r.error.empty()) uiState.attachmentModalError = r.error;
                                      return;
                                  }
                                  std::string copyError;
                                  if (!CopyFileBinary(attachment.localPath, r.path, copyError)) {
                                      uiState.attachmentModalError = copyError;
                                  } else {
                                      state.AddSystemLog("SYSTEM: Attachment saved to " + r.path);
                                  }
                              });
            }
            ImGui::SameLine();
        } else if (isRemoteAttachment) {
            if (ImGui::Button(Tr(uiState, "Save As...", "Guardar como..."), ImVec2(110, 0))) SaveAttachmentAs(client, state, attachment);
            ImGui::SameLine();
        }
        if (ImGui::Button(Tr(uiState, "Close", "Cerrar"), ImVec2(110, 0))) keepOpen = false;
        ImGui::EndPopup();
    }

    if (!keepOpen) ResetAttachmentModal(uiState);
}

}  // namespace

const char* UiStatusLabel(ConnState state) {
    switch (state) {
        case ConnState::DISCONNECTED: return "OFFLINE";
        case ConnState::CONNECTING: return "CONNECTING TOR";
        case ConnState::TOR_READY: return "TOR READY";
        case ConnState::AUTHENTICATING: return "AUTHENTICATING";
        case ConnState::FIRST_LOGIN_REQUIRED: return "FIRST ACCESS";
        case ConnState::UPDATING_CREDENTIALS: return "UPDATING";
        case ConnState::RECONNECTING: return "RECONNECTING";
        case ConnState::AUTHENTICATED: return "SECURE";
        case ConnState::TWO_FACTOR_REQUIRED: return "SECOND FACTOR";
    }
    return "UNKNOWN";
}

ImVec4 UiStatusColor(ConnState state) {
    switch (state) {
        case ConnState::DISCONNECTED: return ImVec4(0.95f, 0.25f, 0.12f, 1.0f);
        case ConnState::CONNECTING: return ImVec4(0.12f, 0.76f, 0.98f, 1.0f);
        case ConnState::TOR_READY: return ImVec4(0.00f, 0.92f, 0.58f, 1.0f);
        case ConnState::AUTHENTICATING: return ImVec4(0.99f, 0.85f, 0.20f, 1.0f);
        case ConnState::FIRST_LOGIN_REQUIRED: return ImVec4(1.00f, 0.68f, 0.22f, 1.0f);
        case ConnState::UPDATING_CREDENTIALS: return ImVec4(0.96f, 0.72f, 0.28f, 1.0f);
        case ConnState::RECONNECTING: return ImVec4(0.65f, 0.82f, 1.0f, 1.0f);
        case ConnState::AUTHENTICATED: return ImVec4(0.00f, 1.00f, 0.45f, 1.0f);
        case ConnState::TWO_FACTOR_REQUIRED: return ImVec4(0.99f, 0.85f, 0.20f, 1.0f);
    }
    return ImVec4(1, 1, 1, 1);
}

void RenderHeaderBar(ChatState& state, ClientUiState& uiState, float width, const UiPalette& palette) {
    const bool compactLayout = IsCompactLayout(width);
    const float headerHeight = HeaderHeightForWidth(width);
    ImGui::GetWindowDrawList()->AddRectFilled(ImVec2(0, 0), ImVec2(width, headerHeight), ImColor(palette.bbsBlue));
    ImGui::SetCursorPos(ImVec2(10, 6));
    ImGui::Text("%s %d <%s>", Tr(uiState, "Active Users", "Usuarios activos"), state.ActiveUserCount(),
                Tr(uiState, "PRIVATE CHAT", "CHAT PRIVADO"));
    const std::string currentIdentity = state.CurrentIdentity();

    const float langButtonWidth = 48.0f;
    ImGui::SetCursorPos(ImVec2(width - langButtonWidth - 10.0f, 6.0f));
    if (ImGui::Button(uiState.spanishUi ? "EN" : "ES", ImVec2(langButtonWidth, 24.0f))) {
        uiState.spanishUi = !uiState.spanishUi;
        client_settings::SaveClientSettings(uiState);
    }
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip("%s",
                          Tr(uiState,
                             "Switch interface to Spanish",
                             "Cambiar interfaz a ingles"));
    }

    if (compactLayout) {
        ImGui::SetCursorPos(ImVec2(10, 28));
        ImGui::TextColored(ImVec4(1, 1, 0, 1), "[%s]",
                           UiStatusLabelForLanguage(state.GetConnectionState(), uiState.spanishUi));
        return;
    }

    ImGui::SetCursorPos(ImVec2(width - 380, 4));
    ImGui::TextDisabled("%s", currentIdentity.empty()
                                    ? Tr(uiState, "Not signed in", "Sin sesion")
                                    : currentIdentity.c_str());
    ImGui::SetCursorPos(ImVec2(width - 380, 22));
    ImGui::TextColored(ImVec4(1, 1, 0, 1), "%s",
                       UiStatusLabelForLanguage(state.GetConnectionState(), uiState.spanishUi));
    // The red tag of the film's MBSE BBS header.
    ImGui::SameLine(0, 8);
    const char* tag = Tr(uiState, "Busy", "Ocupado");
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const ImVec2 size(ImGui::CalcTextSize(tag).x + 16.0f, ImGui::GetTextLineHeight() + 2.0f);
    ImGui::GetWindowDrawList()->AddRectFilled(pos, ImVec2(pos.x + size.x, pos.y + size.y), IM_COL32(204, 0, 0, 255));
    ImGui::SetCursorScreenPos(ImVec2(pos.x + 8.0f, pos.y + 1.0f));
    ImGui::TextUnformatted(tag);
}

void RenderUnauthenticatedUi(ChatClient& client,
                             ChatState& state,
                             ClientUiState& uiState,
                             float width,
                             float height,
                             const UiPalette& palette) {
    const ConnState connState = state.GetConnectionState();
    const bool mustChangeCredentials =
        state.MustChangeCredentials() || connState == ConnState::FIRST_LOGIN_REQUIRED;
    const bool isConnecting = connState == ConnState::CONNECTING ||
                              connState == ConnState::RECONNECTING ||
                              connState == ConnState::DISCONNECTED;

    if (isConnecting) {
        RenderConnectionScreen(state, uiState, width, height, connState, palette);
    } else if (connState == ConnState::TWO_FACTOR_REQUIRED) {
        RenderTwoFactorScreen(client, state, uiState, width, height, connState, palette);
    } else if (mustChangeCredentials) {
        RenderCredentialChangeScreen(client, state, uiState, width, height, connState, palette);
    } else {
        RenderLoginScreen(client, state, uiState, width, height, connState, palette);
    }
}

void RenderAuthenticatedUi(ChatClient& client,
                           ChatState& state,
                           ClientUiState& uiState,
                           float width,
                           float height,
                           const UiPalette& palette) {
    PollFileDialogs();
    const std::string currentIdentity = state.CurrentIdentity();
    const bool compactLayout = IsCompactLayout(width);
    const float headerHeight = HeaderHeightForWidth(width);
    const float footerHeight = FooterHeightForWidth(width);
    const float inputBandHeight = compactLayout ? 96.0f : 84.0f;
    const float inputTop = height - footerHeight - inputBandHeight;
    float feedTop = headerHeight;
    const std::vector<std::string> activeUsers = state.SnapshotActiveUsers();

    if (compactLayout) {
        ImGui::SetCursorPos(ImVec2(8, headerHeight + 6));
        if (ImGui::Button(uiState.usersPanelOpen
                              ? Tr(uiState, "Hide Users", "Ocultar usuarios")
                              : Tr(uiState, "Show Users", "Ver usuarios"),
                          ImVec2(136, 34))) {
            uiState.usersPanelOpen = !uiState.usersPanelOpen;
        }
        feedTop += 46.0f;  // the status is already in the header

        if (uiState.usersPanelOpen) {
            ImGui::SetCursorPos(ImVec2(8, feedTop));
            ImGui::BeginChild("##CompactUsers", ImVec2(width - 16.0f, 84.0f), true);
            for (std::size_t index = 0; index < activeUsers.size(); ++index) {
                const std::string& user = activeUsers[index];
                const bool isMe = (user == currentIdentity);
                ImGui::TextColored(isMe ? palette.bbsMagenta : palette.bbsLime, "%s", user.c_str());
                RenderUserContextMenu(uiState, user, isMe);
                if (index + 1 < activeUsers.size()) ImGui::SameLine();
            }
            ImGui::EndChild();
            feedTop += 92.0f;
        }
    }

    if (!compactLayout) {
        ImGui::SetCursorPos(ImVec2(0, headerHeight));
        ImGui::BeginChild("##Nodes", ImVec2(width * 0.18f, inputTop - headerHeight), false);
        ImGui::Spacing();
        for (const auto& user : activeUsers) {
            const bool isMe = (user == currentIdentity);
            ImGui::TextColored(isMe ? palette.bbsMagenta : palette.bbsLime, " %s", user.c_str());
            RenderUserContextMenu(uiState, user, isMe);
        }
        ImGui::EndChild();

        ImGui::GetWindowDrawList()->AddLine(
            ImVec2(width * 0.18f, headerHeight),
            ImVec2(width * 0.18f, inputTop),
            ImColor(palette.bbsWhite),
            2.0f);

        ImGui::SetCursorPos(ImVec2(width * 0.18f + 5, headerHeight));
        ImGui::BeginChild("##Feed", ImVec2(width * 0.82f - 5, inputTop - headerHeight), false);
    } else {
        ImGui::SetCursorPos(ImVec2(8, feedTop));
        ImGui::BeginChild("##Feed", ImVec2(width - 16.0f, inputTop - feedTop), false);
    }
    ImGui::SetWindowFontScale(compactLayout ? 0.88f : 0.92f);
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(4, 1));
    const std::vector<LogEntry> logs = state.SnapshotLogs();
    // Wrapped lines have different heights, so no ListClipper (it assumes one
    // height); the feed holds at most 1000 entries and off-screen ones are
    // not drawn (RenderCopyableLine).
    {
        for (int index = 0; index < static_cast<int>(logs.size()); ++index) {
            const LogEntry& entry = logs[index];
            const std::string lineId = "copy_line_" + std::to_string(index);
            if (entry.isSystem) {
                RenderCopyableLine(lineId, entry.text, ImVec4(0.7f, 0.7f, 0.7f, 1.0f));
                continue;
            }

            const bool isMe = (entry.user == currentIdentity);
            const ImVec4 lineColor = isMe ? palette.bbsMagenta : palette.bbsLime;
            if (entry.isAttachment) {
                const std::string attachmentLine =
                    "<" + entry.user + "> [" + AttachmentKindToLabel(entry.attachment.kind) + "] " +
                    entry.attachment.displayName + " (" + FormatAttachmentSize(entry.attachment.sizeBytes) + ")";
                const bool clicked = RenderCopyableLine(lineId, attachmentLine, lineColor);
                if (clicked && (compactLayout || ImGui::IsMouseDoubleClicked(0)))
                    HandleAttachmentClick(client, state, uiState, entry.attachment);
                continue;
            }

            RenderCopyableLine(lineId, "<" + entry.user + "> " + entry.text, lineColor);
        }
    }
    if (uiState.autoScroll && ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 20.0f) ImGui::SetScrollHereY(1.0f);
    ImGui::PopStyleVar();
    ImGui::SetWindowFontScale(1.0f);
    ImGui::EndChild();

    ImGui::GetWindowDrawList()->AddRectFilled(
        ImVec2(0, inputTop),
        ImVec2(width, height - footerHeight),
        ImColor(palette.bbsBlue));

    const float composerScale = compactLayout ? 1.02f : 1.12f;
    const float consoleHeight = compactLayout ? 52.0f : 50.0f;
    const float bandHeight = height - footerHeight - inputTop;
    const float consoleY = inputTop + (bandHeight - consoleHeight) * 0.5f;
    const float attachButtonWidth = compactLayout ? 116.0f : 96.0f;
    const float gap = 10.0f;
    const float leftPad = 10.0f;
    const float consoleWidth = width - leftPad * 2.0f - attachButtonWidth - gap;

    ImGui::SetWindowFontScale(composerScale);
    ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(8.0f, 0.0f));
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0, 0, 0, 1));
    ImGui::PushStyleColor(ImGuiCol_Border, palette.bbsWhite);
    ImGui::SetCursorPos(ImVec2(leftPad, consoleY));
    ImGui::BeginChild("##ConsoleInputBox", ImVec2(consoleWidth, consoleHeight), true,
                      ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);

    const float textY = (consoleHeight - ImGui::GetTextLineHeight()) * 0.5f;
    ImGui::SetCursorPos(ImVec2(8.0f, textY));
    ImGui::TextColored(palette.bbsMagenta, "%s", currentIdentity.c_str());
    ImGui::SameLine(0, 0);
    ImGui::TextColored(palette.bbsLime, "-->");
    ImGui::SameLine();

    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(4.0f, 0.0f));
    ImGui::PushStyleColor(ImGuiCol_FrameBg, ImVec4(0, 0, 0, 1));
    ImGui::PushStyleColor(ImGuiCol_FrameBgHovered, ImVec4(0, 0, 0, 1));
    ImGui::PushStyleColor(ImGuiCol_FrameBgActive, ImVec4(0, 0, 0, 1));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0, 0, 0, 0));
    ImGui::SetNextItemWidth(-1.0f);
    uiState.completionCandidates = activeUsers;
    if (!ImGui::IsAnyItemActive() && !ImGui::IsPopupOpen("", ImGuiPopupFlags_AnyPopupId))
        ImGui::SetKeyboardFocusHere(0);
    if (ImGui::InputText("##CMD",
                         uiState.input,
                         sizeof(uiState.input),
                         ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_CallbackAlways |
                             ImGuiInputTextFlags_CallbackHistory | ImGuiInputTextFlags_CallbackCompletion,
                         CommandInputCallback,
                         &uiState)) {
        const std::string submitted = TrimCopy(uiState.input);
        if (!submitted.empty()) {
            if (uiState.inputHistory.empty() || uiState.inputHistory.back() != submitted) {
                uiState.inputHistory.push_back(submitted);
                if (uiState.inputHistory.size() > kMaxInputHistory)
                    uiState.inputHistory.erase(uiState.inputHistory.begin());
            }
            uiState.historyPos = -1;
            uiState.historyDraft.clear();
            ProcessLocalCommand(client, state, currentIdentity, submitted);
        }
        std::memset(uiState.input, 0, sizeof(uiState.input));
        // Enter deactivates the field; take the focus back in this same frame
        // so keys typed right after Enter are not lost.
        ImGui::SetKeyboardFocusHere(-1);
    }
    ImGui::PopStyleColor(4);
    ImGui::PopStyleVar();
    ImGui::EndChild();
    ImGui::PopStyleColor(2);
    ImGui::PopStyleVar(2);

    ImGui::SameLine(0, gap);
    ImGui::SetCursorPosY(consoleY);
    if (ImGui::Button(Tr(uiState, "Attach", "Adjuntar"), ImVec2(attachButtonWidth, consoleHeight))) {
        HandleAttachButton(client, state, uiState);
    }
    ImGui::SetWindowFontScale(1.0f);

    RenderAttachPickerModal(client, state, uiState);
    RenderAttachmentModal(client, state, uiState);
    RenderTwoFactorSetupModal(client, state, uiState);
}

void RenderFooterBar(float width, float height) {
    const bool compactLayout = IsCompactLayout(width);
    const float footerHeight = FooterHeightForWidth(width);
    ImGui::GetWindowDrawList()->AddRectFilled(ImVec2(0, height - footerHeight), ImVec2(width, height), ImColor(0.0f, 0.0f, 0.66f, 1.0f));

    // The film's clock line ("20:22:28 2003 TZUTC 0200 Thu Aug 22 18:22:28
    // 2003 UTC 0200"), with real values: local time and offset, then UTC.
    const std::time_t now = std::time(nullptr);
    const std::tm local = *std::localtime(&now);
    const std::tm utc = *std::gmtime(&now);
    char localClock[24];
    char utcClock[24];
    char date[24];
    char offset[8];
    std::strftime(localClock, sizeof(localClock), "%H:%M:%S %Y", &local);
    std::strftime(utcClock, sizeof(utcClock), "%H:%M:%S %Y", &utc);
    std::strftime(date, sizeof(date), "%a %b %d", &local);
    std::strftime(offset, sizeof(offset), "%z", &local);
    const char* zone = offset[0] == '+' ? offset + 1 : offset;  // the film prints "0200", not "+0200"
    const ImVec4 cyanPale(0.6f, 1.0f, 1.0f, 1.0f);
    const ImVec4 yellowPale(0.9f, 1.0f, 0.6f, 1.0f);
    const std::string left = std::string(localClock) + " TZUTC " + zone;
    const std::string right = std::string(utcClock) + " UTC 0000";
    const std::string full = compactLayout ? std::string(date) + "  " + localClock : left + " " + date + " " + right;
    ImGui::SetCursorPos(ImVec2((width - ImGui::CalcTextSize(full.c_str()).x) * 0.5f, height - 32));
    if (compactLayout) {
        ImGui::TextColored(yellowPale, "%s", date);
        ImGui::SameLine();
        ImGui::TextColored(cyanPale, " %s", localClock);
    } else {
        ImGui::TextColored(cyanPale, "%s", left.c_str());
        ImGui::SameLine();
        ImGui::TextColored(yellowPale, "%s", date);
        ImGui::SameLine();
        ImGui::TextColored(cyanPale, "%s", right.c_str());
    }
}
