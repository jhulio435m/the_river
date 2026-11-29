# The River

Private chat over Tor. The pieces are a C++17 server that runs behind an onion service, a GUI client (Dear ImGui; Linux, Windows and Termux) and an admin console. Login is SCRAM-SHA-256 with mutual authentication, each installation signs its logins with a device key, two-factor authentication (TOTP) is optional, and private messages and attachments are end-to-end encrypted.

The current code speaks protocol v2 ([docs/PROTOCOL_V2.md](docs/PROTOCOL_V2.md)). v1 clients don't work with it: the server answers them with `CLIENTE OBSOLETO` and closes the connection, so update the server, clients and admin console together. On first start the server migrates an existing database. v1 password hashes become SCRAM credentials, so users keep their passwords.

The latest published release (v1.0.3) is still protocol 1. Until a protocol 2 release is out, build from source.

## Repository layout

```
apps/          entry points: server/main.cpp, admin/main.cpp, client/ui_{glfw,win32,termux}.cpp
src/ include/  the code, by layer (include/ mirrors src/)
  common/          sockets, Tor, crypto (SCRAM, E2E, TOTP, device keys), config
  common/protocol/ the v2 wire format, shared by server, client and admin console
  server/          session loop, handlers/ (auth, 2FA, messaging, attachments, admin), SQLite repository
  client/          ChatClient (one file per feature), chat state, ImGui screens, platform adapters
tests/         unit, crypto, integration, server-handler and end-to-end suites (ctest)
third_party/   vendored, unmodified: imgui (core + the backends we use), sqlite, stb, qrcodegen
assets/fonts/  fonts the client loads at runtime
scripts/       build scripts, Termux helpers, demo recorder (scripts/demo/)
docs/          protocol spec, user guides, privacy and Termux setup
site/          project website
```

Dependencies only point down: UI, then client features, then protocol, then common. Each side routes incoming lines through one table: `kCommandRoutes` in `src/server/server_session.cpp`, `kAdminRoutes` in `src/server/handlers/admin_commands.cpp` and `kLineRoutes` in `src/client/chat_client_lines.cpp`. A new protocol command needs a parser in `common/protocol/messages`, a handler in the matching server `handlers/` file or client `chat_client_*` file, and one row in the table.

## Build

With CMake, which also builds and runs the tests:

```bash
cmake -S . -B build && cmake --build build -j && ctest --test-dir build --output-on-failure
```

Without CMake, the scripts in `scripts/` write the binaries to the repository root. They share their source lists through `scripts/sources.sh`.

- `scripts/build_linux.sh`: server, admin console and client for Linux. Inside Termux it builds the Termux client instead of the desktop one.
- `scripts/build_client_linux.sh`, `scripts/build_client_termux.sh`: only the client.
- `scripts/build_client_windows.sh`: only the 64-bit Windows client (mingw-w64 from Linux, or g++ inside MSYS2).
- `scripts/build_windows.sh`: Windows server, admin console and 32-bit client (mingw-w64 i686). Set `MINGW_OPENSSL_PREFIX` if OpenSSL for mingw is not on the default path.

Git ignores the binaries, databases, logs and Tor data.

The tests need neither Tor nor a display. `river_e2e_server_tests` drives the real server binary over TCP, and `river_e2e_client_tests` runs the real client through a local SOCKS5 shim against scripted fake servers and against the real server. The end-to-end and server-handler suites are only built on POSIX.

## Configuration

[docs/PRIVACY_SETUP.md](docs/PRIVACY_SETUP.md) lists every setting, and `.env.example` is a template. The code contains no onion address, shared key, admin password or default user password.

Clients (GUI and admin console) only need `THE_RIVER_ONION`. `THE_RIVER_AES_KEY` belongs to the server, which uses it to encrypt history, logs and 2FA secrets at rest. No one needs it to connect, so if someone asks you for it, don't give it.

## Accounts and login

An admin creates accounts with `/newuser`. Each new account gets a random one-time password that only the admin sees. On first login the user picks a new name and a password of at least 12 characters. The password never crosses the network: the client sends only a SCRAM verifier.

### Device keys

Each installation has an Ed25519 key in `river_device.key`, created on first use with mode 0600. Treat it like an SSH key without a passphrase. Every login is signed with it.

- The first device that logs into an account is registered automatically. Accounts migrated from older versions register their first device on their next login.
- Any other device needs a one-time enrollment code from the admin: `/newdevice <user>`, valid for 7 days. Type it in the "Código de alta" field of the login screen, or at the admin console prompt. Without a code the server answers `SYSTEM: DISPOSITIVO NO AUTORIZADO.`
- Admins see the devices with `/devices <user>` and remove one with `/revokedevice <user> <fingerprint>`, which also ends that user's sessions. `/whois` shows the number of devices and whether 2FA is on. `/fingerprint device` shows this installation's device fingerprint.
- Once an account has a device, the HWID no longer lets anyone log in. HWID bans still apply.

Back up `river_device.key` together with `river_identity_<user>.key` and `river_known_keys.txt`. If you lose it, you need a new enrollment code.

### Two-factor authentication

TOTP (RFC 6238: 6 digits, 30 s steps). It works with Aegis, 2FAS, Google Authenticator, Authy or any compatible app. The server does not need an account with them or a phone number.

- `/2fa on` shows a QR code (`otpauth://totp/TheRiver:<user>`) and the same secret in Base32. Confirm with a 6-digit code from the app. The server then shows 8 one-time backup codes, once only.
- After that, login asks for the code once the password has been checked. The login screen has a "use a backup code" option.
- `/2fa off <code or backup code>` turns it off.
- If the link drops, the client reconnects with a single-use resume token instead of asking for the code again. The token is valid for 12 hours, is bound to the user and HWID, and is kept only in client memory. `/logout`, a kick, a ban, a password reset and `/2fa off` revoke it.
- If a user has lost both the phone and the backup codes, an admin runs `/reset2fa <user>`.

Admin accounts must enable 2FA. Until they do, the server refuses every admin command except `/help`. Starting the server with `THE_RIVER_ADMIN_2FA=optional` lifts this requirement, for recovery. It does not skip the code for an admin who already has 2FA on: that admin needs a backup code, or another admin's `/reset2fa`. In the admin console the commands are `/2fa on`, `/2fa confirm <code>` and `/2fa off <code>`, and the QR code is drawn in the terminal.

## Security model

What it protects:

- Passwords never reach the server. Login is a SCRAM proof, and the first-login change sends only a verifier. The client checks the server's signature, so a fake server cannot complete a login. The database stores nothing equivalent to a password.
- Once an account has a registered device, a stolen password alone is not enough. A new device also needs an admin-issued enrollment code, and with 2FA on it also needs the TOTP code. TOTP codes are accepted once, and failed codes are throttled like failed passwords. An account with no registered device yet (new or migrated, not logged in since) still accepts its first device, or an old-style unsigned login bound to the HWID.
- Private messages and attachment contents are end-to-end encrypted (X25519 + HKDF + AES-256-GCM, `RE2` envelopes). The server only relays or queues envelopes it cannot open.

What it does not protect:

- Room messages are readable by the server. It stores recent history, encrypted at rest with `THE_RIVER_AES_KEY`. In transit they are protected only by the Tor circuit to the onion service.
- Attachment offers (file name, MIME type, size) are room broadcasts. The server and everyone in the room see them.
- The server sees the metadata: who is online, who sends a PM or attachment to whom, sizes and timing, HWIDs, device and identity public keys.
- Key trust is TOFU. The first key seen for a user is pinned in `river_known_keys.txt`. If that key later changes, the client shows `[!] La clave de <user> cambio (huella ...)` and holds outgoing PMs until you run `/trust <user>`. A malicious server could hand out a wrong key on first contact. Only comparing `/fingerprint` over another channel rules that out.
- There is no forward secrecy beyond the sender's per-message ephemeral key. Each envelope also uses the recipient's long-term key, so anyone who later gets a recipient's identity key file and password can decrypt recorded envelopes sent to them.
- The HWID (`.the_river_machine_id` or `THE_RIVER_MACHINE_ID`) is reported by the client and can be faked. HWID bans slow someone down, nothing more.
- The device key file has no passphrase. Anyone who copies it, together with the password (and the TOTP code if 2FA is on), can log in as that device.
- The admin console has no identity key. It cannot send or read E2E private messages.

## Client files

The client keeps these files in its working directory:

- `river_identity_<user>.key`: your E2E identity key, encrypted with your password.
- `river_device.key`: this installation's device key.
- `river_known_keys.txt`: pinned peer fingerprints.
- `river_seen_ids.txt`: IDs of received PMs, used to drop replays.
- `river_client.cfg`: UI preferences.
- `.the_river_machine_id`: the HWID.
- `attachments_cache/`: received files.

Optional settings: `THE_RIVER_CLIENT_LOG=1` writes a diagnostic `client_runtime.log`, which never contains message contents or credentials. `THE_RIVER_TOR_PROXY_PORT` changes the local Tor SOCKS port (default 9050).

## Commands

### Client (GUI)

| Command | What it does |
| --- | --- |
| `/help` (`/?`) | List local commands. |
| `/msg <user> <text>` (`/pm`, `/w`) | Send an E2E private message. If the user is offline, the server queues it (up to 200 per recipient, 7 days). |
| `/r <text>` (`/reply`) | Reply to the last private conversation. |
| `/fingerprint [user]` (`/fp`) | Show your key fingerprint, or another user's. Compare it with them over another channel. |
| `/fingerprint device` | Show this installation's device-key fingerprint (the one admins see in `/devices`). |
| `/trust <user>` | Accept a user's changed key after checking it, and send what was held. |
| `/2fa on` / `/2fa off <code>` | Turn two-factor authentication on or off (see above). |
| `/users` (`/who`) | List connected users. |
| `/ping` | Measure round-trip time to the server. |
| `/clear` | Clear the local feed. |
| `/logout` (`/quit`) | End the session and return to the login screen. |
| `/adminhelp` | Admins only: ask the server for the admin command list. |

Any other `/command` goes to the server. For admins, that is how admin commands are sent from the GUI.

In the input box, Up and Down recall sent lines and Tab completes nicknames. Right-clicking a user in the list offers *Private message* and *Copy name*.

After login the server replays the last 100 room messages, marked as history and without notifications, then delivers any queued private messages. After a dropped link the client logs in again on its own, using the session's credentials, which it keeps only in memory. It does not do this after a kick, a ban, `/logout`, or when the same account logs in from another connection.

### Admin

Admin commands are sent by an admin account, from the admin console (`the_river_admin`) or the GUI client. All of them except `/help` require the admin to have 2FA enabled (see above).

| Command | What it does |
| --- | --- |
| `/help` | List admin commands. |
| `/newuser` | Create the next `userN` account. Its one-time password is shown only to you, so send it to the invitee privately. |
| `/passwd <user> <password>` | Set a user's password. In the console, `/passwd <user>` asks for it without echo. Revokes the user's resume tokens. |
| `/users` | Connected users. |
| `/accounts` | All accounts, marked `[admin]`, `[pendiente]` (first login not done) or `[sin hwid]`. |
| `/whois <user>` | Status, HWID, key fingerprint, number of devices, 2FA. |
| `/kick <user> [reason]` | Disconnect a user. |
| `/banuser <user> [reason]` | Ban the HWID recorded for that user. |
| `/banhwid <hwid> [reason]` / `/unbanhwid <hwid>` | Ban or unban a HWID. |
| `/bans` | List banned HWIDs. |
| `/resethwid <user>` | Clear the recorded HWID. The next login records a new one. |
| `/deluser <user>` | Delete an account and everything stored for it. |
| `/announce <text>` | Send an announcement to the room. |
| `/reset2fa <user>` | Turn off 2FA for a user who lost the phone and the backup codes. |
| `/newdevice <user>` | Issue a one-time enrollment code for a new device (7 days). It is shown only to you. |
| `/devices <user>` | List a user's devices: fingerprint, when added, last use. |
| `/revokedevice <user> <fingerprint>` | Remove a device and end that user's sessions. |

The console also has `/clear`, `/exit` and `/2fa on|confirm|off`. It needs only `THE_RIVER_ONION` and a running Tor. It cannot send or read E2E private messages: incoming ones show as `[PM cifrado de <user>]`.
