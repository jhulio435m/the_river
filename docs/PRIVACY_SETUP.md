# Privacy setup

No deployment secret lives in the source code. Set the values below in the shell, the service manager or your secret store before starting the binaries.

Most settings can also go in a file. The binaries read the first one of these that exists: `tor_data/runtime.env` or `.env.local` in the working directory, then the same two next to the executable. Real environment variables take precedence over the file. `THE_RIVER_ADMIN_2FA`, `THE_RIVER_MACHINE_ID`, `THE_RIVER_MACHINE_ID_FILE` and `THE_RIVER_CLIENT_LOG` are read only from the environment. `.env.example` is a template. Keep the real file private and out of Git.

## Client and admin console

The only required setting:

```bash
export THE_RIVER_ONION="<tu-direccion>.onion"
```

Clients do not use `THE_RIVER_AES_KEY`.

Optional:

```bash
export THE_RIVER_TOR_PROXY_PORT="9050"   # local Tor SOCKS5 port; with a non-default port the client does not try to start Tor
export THE_RIVER_CLIENT_LOG=1            # writes client_runtime.log (no message contents, credentials or keys)
export THE_RIVER_MACHINE_ID_FILE=".the_river_machine_id"   # where the HWID is kept
export THE_RIVER_MACHINE_ID="<hex>"      # fixed HWID instead of the file (tests, demo)
```

The client always connects to the onion service on port 80.

## Server

Required:

```bash
export THE_RIVER_AES_KEY="<32+ random characters>"   # e.g. $(openssl rand -hex 32)
export THE_RIVER_ADMIN_BOOTSTRAP_PASSWORD="replace-before-first-run"
```

The server refuses to start without both. `THE_RIVER_AES_KEY` must be at least 32 characters. It encrypts room history, the chat log and the 2FA secrets at rest. Never give it to clients.

The bootstrap password is used only to create the admin account the first time the database is created. Changing it later has no effect: change the admin's password with `/passwd`.

Optional:

```bash
export THE_RIVER_ADMIN_USER="admin"
export THE_RIVER_DB="secure_river.db"
export THE_RIVER_LOG="chat_history.log"
export THE_RIVER_BIND_ADDR="127.0.0.1"
export THE_RIVER_PORT="8888"          # listen port (1-65535)
export THE_RIVER_ADMIN_2FA=optional   # recovery only: admins may use commands without 2FA
```

The server does not run Tor itself. Point the hidden service at it in your torrc, for example `HiddenServicePort 80 127.0.0.1:8888`.

Leave `THE_RIVER_NEW_USER_PASSWORD` unset. `.env.example` still has a line for it, so delete that line when you copy the template. Without it, `/newuser` generates a random one-time initial password for each account (16 characters, no look-alike characters). The password appears only in the reply to the admin who ran the command. It is never logged and cannot be shown again: use `/passwd <user> <key>` if it is lost. Give each password to its invitee over a private channel. If the variable is set (legacy mode), every new account shares that password, so any invitee could claim another pending account. The server logs a warning at start-up in that case.

Besides the database and the chat log, the server writes `server_runtime.log`/`.jsonl` and `admin_audit.log`/`.jsonl` in its working directory. These are plain text with user names, HWIDs and admin actions.

## Client files

All of these live in the client's working directory.

- `river_identity_<user>.key`: the X25519 identity key for private messages and attachments, encrypted with the account password, mode 0600. If it is lost or cannot be decrypted, a new key is generated and published, and every peer sees `[!] La clave de <user> cambio (huella ...)` and has to `/trust` you again.
- `river_device.key`: this installation's Ed25519 device key, mode 0600, with no passphrase. It signs every login. If you lose it, you need a new enrollment code from the admin (`/newdevice`). Anyone who has a copy of it plus your password (and your TOTP code, if 2FA is on) can log in as you.
- `river_known_keys.txt`: TOFU pins of peers' keys, one `user fingerprint` per line. Without it, the next key seen for each peer is trusted silently.
- `river_seen_ids.txt`: IDs of received private messages, used to drop replays.
- `river_client.cfg`: UI preferences. It is safe to delete.
- `.the_river_machine_id`: the HWID reported to the server. It is generated at random on first run, not derived from the host name. Deleting it changes the HWID the server sees.

Back up the identity key, the device key and the known-keys file together, and keep them private.

Check keys out of band: `/fingerprint` prints yours, `/fingerprint <user>` a peer's.

## Operational notes

- Do not commit the hidden-service directory (`CirculoServer/` is ignored for that reason). Tor must generate that identity locally.
- If an `hs_ed25519_secret_key` was ever pushed or shared, rotate the onion service.
- If a build, a guide or the repository history ever contained `THE_RIVER_AES_KEY`, rotate it. Earlier guides in this repository did. Rotating it makes everything encrypted with the old key unreadable: room history, and also the stored 2FA secrets. Accounts with 2FA stay protected but their authenticator codes stop working: they can still log in with a backup code, and an admin can run `/reset2fa <user>` so they can enable 2FA again with a new QR.
- Protocol v2 does not work with v1 clients. A v1 database is migrated automatically when the server starts (password hashes become SCRAM credentials, and users keep their passwords). Accounts register their first device key on their next login.
- `THE_RIVER_ADMIN_BOOTSTRAP_PASSWORD` and the initial passwords from `/newuser` are bootstrap values, not long-term passwords. Each invitee replaces theirs on first login.
- Admin accounts must enable 2FA (`/2fa on`) before admin commands work. `THE_RIVER_ADMIN_2FA=optional` lifts that requirement. Use it only as a temporary recovery measure and remove it afterwards. It does not skip the code for an admin who already has 2FA. An admin who lost the authenticator logs in with a backup code, or another admin runs `/reset2fa`.
- The chat history log stores a sealed audit entry with a SHA-256 of the payload, not the message itself.
