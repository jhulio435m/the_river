# The River: protocol v2

This is the wire protocol spoken by the server, the GUI client, the admin console and the tests. There is no v1 compatibility mode (v1 login was pass-the-hash): v1 clients get a clear error and are disconnected.

What v2 changed from v1:

1. The server database never stores anything equivalent to a password (SCRAM).
2. Clients have no shared symmetric key. `THE_RIVER_AES_KEY` is server-only and encrypts logs, history and 2FA secrets at rest. Deleting or banning a user revokes their access at once.
3. Private messages and attachment payloads are end-to-end encrypted between users. Room messages are protected in transit by the Tor circuit to the onion service, and the server can read them by design.
4. Room history and offline private messages.
5. An explicit protocol version.

Framing uses TRV1 frames (`net_platform.h`). Text frames carry the lines below. `b64` means standard base64 (`common/base64.h`). Fields are separated by `:`, and any field that can hold arbitrary bytes is b64.

## 1. Crypto primitives (`common/scram.h`, `common/e2e_crypto.h`)

Everything uses the OpenSSL 3 EVP APIs.

### 1.1 SCRAM-SHA-256 style credentials (`river::scram`)

```
SaltedPassword  = PBKDF2-HMAC-SHA256(password, salt, iter, 32)
ClientKey       = HMAC(SaltedPassword, "Client Key")
StoredKey       = SHA256(ClientKey)
ServerKey       = HMAC(SaltedPassword, "Server Key")
AuthMessage     = "river-auth-v2|" + user + "|" + hwid + "|" + clientNonce + "|" + combinedNonce + "|" + saltHex + "|" + iter
ClientSignature = HMAC(StoredKey, AuthMessage)
ClientProof     = ClientKey XOR ClientSignature          (32 bytes)
ServerSignature = HMAC(ServerKey, AuthMessage)
```

- `SaltedPassword` is the same digest as the v1 `pbkdf2-sha256$iter$saltHex$hashHex`, so v1 hashes migrate without user action.
- Stored credential: `scram-sha256$<iter>$<saltHex>$<storedKeyHex>$<serverKeyHex>`.
- The server checks `SHA256(ClientProof XOR ClientSignature) == StoredKey` in constant time.
- The client must verify `ServerSignature` (mutual authentication) before it trusts `ACCESO CONCEDIDO` or sends a 2FA code.
- New credentials use 210000 iterations (`scram::kDefaultIterations`) and a 16-byte random salt.

### 1.2 Identity keys and E2E envelopes (`river::e2e`)

- Each user has an X25519 identity key pair. The public key is 32 raw bytes.
- Fingerprint: the first 16 bytes of SHA256(pubkey) in hex, in groups of four separated by `-` (`xxxx-xxxx-...`, 8 groups).
- Sealing (sender S's static key, recipient R's static public key):
  1. generate an ephemeral X25519 key pair E;
  2. `dh1 = X25519(E.priv, R.pub)`, `dh2 = X25519(S.priv, R.pub)`;
  3. `key = HKDF-SHA256(ikm = dh1 || dh2, salt = E.pub, info = "river-e2e-v2|" + context + "|" + fromUser + "|" + toUser, 32)`;
  4. AES-256-GCM with a random 12-byte nonce, AAD = `info`;
  5. envelope: `"RE2" | version (1 byte, = 1) | E.pub (32) | nonce (12) | ciphertext | tag (16)`.
- Opening mirrors this with `dh1 = X25519(R.priv, E.pub)` and `dh2 = X25519(R.priv, S.pub)`. Any error fails closed.
- `context` is `"pm"` for private messages and attachment control, and `"att:" + attachmentId` for attachment chunks.
- Local identity file: `river_identity_<user>.key` in the client's working directory, mode 0600 on POSIX. Content: `"RIK1" | salt (16) | nonce (12) | AES-256-GCM(privkey (32)) | tag (16)`, with key = PBKDF2-HMAC-SHA256(password, salt, 210000, 32). It is re-encrypted when the password changes, and renamed when the user name changes. If the file is missing or cannot be decrypted, a new key pair is generated and published, and peers see a key-change warning.

## 2. Handshake and authentication

```
S: SYSTEM: UPLINK ESTABLISHED. PROTO=2
C: [AUTH_START]:2:<user>:<hwid>:<clientNonceHex32>
S: AUTH_CHALLENGE2:<combinedNonceHex>:<saltHex>:<iter>     (combined = clientNonce + 32 server hex chars)
C: [AUTH_PROOF]:<user>:<hwid>:<combinedNonceHex>:<clientProofB64>[:<devicePubB64>:<deviceSigB64>[:<enrollCode>]]
S (success): AUTH_OK:<serverSignatureB64>
             [SYSTEM: Equipo registrado para <user> (huella <fp>).]   (new device, section 7)
             then one of:
               SYSTEM: 2FA REQUIRED.                         (2FA on, section 6)
               SYSTEM: ACCESO CONCEDIDO.  SESSION:<id> ...   (normal login)
               SYSTEM: FIRST LOGIN. CHANGE REQUIRED.         (first login)
S (failure): SYSTEM: CREDENCIALES INCORRECTAS. | SYSTEM: ACCESO BLOQUEADO. |
             SYSTEM: HWID NO RECONOCIDO. | SYSTEM: DISPOSITIVO NO AUTORIZADO.
```

- Unknown users also get an `AUTH_CHALLENGE2`, with a deterministic fake salt and the default iteration count, so the answer does not reveal whether a user exists. The proof then fails as usual. The salt is derived as described under Implementation notes.
- A challenge is valid for 60 s. Failed logins are throttled, not locked out (see "Login failure policy" under Implementation notes).
- Any v1 line (`[LOGIN_INIT]:`, `[LOGIN_PROOF]:`, `[CHANGE]:`) gets `SYSTEM: CLIENTE OBSOLETO. Actualiza al protocolo 2.`
- If the banner lacks `PROTO=2`, the client shows "Servidor incompatible (se requiere protocolo 2)." and does not log in.

### 2.1 First-login change (the password never leaves the client)

```
C: [CHANGE2]:<newUser>:<saltHex>:<iter>:<storedKeyHex>:<serverKeyHex>
S: SYSTEM: ACTUALIZADO.  SYSTEM: ACCESO CONCEDIDO.  SESSION:<id> ...
   or SYSTEM: ERROR ACTUALIZANDO USUARIO.
```

The client enforces the password policy locally (12 to 128 characters, no `:`). The server checks the user name, that `iter` is exactly 210000, and the field lengths and hex.

## 3. Key directory

After `ACCESO CONCEDIDO` the client publishes its key:

```
C: [KEY_SET]:<pubkeyB64>
S: SYSTEM: CLAVE PUBLICA REGISTRADA.        (or SYSTEM: CLAVE PUBLICA RECHAZADA.)
C: [KEY_GET]:<user>
S: KEY:<user>:<pubkeyB64>        or   KEY:<user>:-     (unknown user / no key)
```

- The server stores one current key per user (`user_keys(username PK, pubkey, updated_at)`) and broadcasts `KEY_CHANGED:<user>` to authenticated clients when it changes.
- The client keeps TOFU pins in `river_known_keys.txt`, one `user fingerprint` per line. A key seen for the first time is pinned. A changed key is not re-pinned automatically (see 4.4, "Key changes").
- `/fingerprint [user]` prints your own fingerprint or a peer's.

## 4. Messages

### 4.1 Room (readable by the server, protected by Tor)

```
C: [MSG]:<textB64>
S→all: MSG:<fromUser>:<unixTs>:<textB64>
```

The server stores each room message in `room_history(id INTEGER PK, ts, from_user, body)`, with `body` encrypted at rest by `river::SealPayload` (server-only key). It keeps the newest 500 rows. The payload limit is 8 KiB decoded.

After login the server sends the latest 100 messages:

```
S: HISTORY_BEGIN:<count>
S: HIST:<fromUser>:<unixTs>:<textB64>     (count times, oldest first)
S: HISTORY_END
```

The client shows them with their own timestamps and marks them as history (no new-message notification).

### 4.2 Private messages (E2E)

```
C: [PM2]:<toUser>:<envelopeB64>
S→to: PM2:<fromUser>:<unixTs>:<envelopeB64>
```

- If the recipient exists but is offline, the server stores the envelope in `offline_pm(id PK, to_user, from_user, ts, envelope)` (at most 200 per recipient, 7 days) and answers `SYSTEM: Mensaje privado en cola para <user>.` On the recipient's next login, after the history, it delivers them as `PM2:` lines and deletes them.
- Unknown user: `SYSTEM: Usuario '<user>' no encontrado.`
- The client fetches (`KEY_GET`) and caches the recipient's key before sending. If the recipient has no key, the client shows the local error "<user> aun no tiene clave publica." Messages waiting for a key reply go out when the `KEY:` line arrives.
- If decryption fails, the client logs `[PM ilegible de <user>]`.
- Envelope plaintext: UTF-8 text, or the attachment control strings `@attachreq|...`, `@attachmeta|...`, `@attacherr|...`, wrapped in RM1 (4.4).

### 4.3 Attachments

- Offer (room broadcast; the server sees the metadata): `C: [ATTACH2]:<id>:<kind>:<nameB64>:<mimeB64>:<size>` → `S→all: ATTACH2:<fromUser>:<id>:<kind>:<nameB64>:<mimeB64>:<size>`.
- Request, meta and error messages are E2E envelopes sent with `[PMX]:` instead of `[PM2]:`. The format is the same, but the server never queues PMX: it forwards only if the recipient is online. (The server cannot see the message type, so the client picks the command.)
- Chunks are binary frames of type 2. Each chunk payload is an E2E envelope with `context = "att:" + id`, sealed per chunk from sender to requester. Chunks have their own per-minute budget, separate from offers.
- The receiver streams chunks to `<target>.part` on disk (it never buffers the whole file), checks the size and SHA-256 at the end, then renames the file.

### 4.4 Client-side message integrity

These rules are client-only. The server relays envelopes without opening them.

RM1 plaintext. Every PM2 and PMX envelope (text PMs and `@attach*` control alike) seals

```
RM1|<msgIdHex32>|<senderUnixTs>|<payload>
```

- `msgIdHex32`: 16 random bytes as 32 lowercase hex characters, new for each send.
- `senderUnixTs`: the sender's clock in decimal seconds (> 0) at sealing time.
- `payload`: the text or `@attach*` string. It may contain `|`.

After opening the envelope, the receiver:

1. Rejects plaintext that does not match `RM1|` + 32 lowercase hex + `|` + digits + `|`, logging `[PM ilegible de <user>]`. There is no legacy format.
2. Drops messages whose `senderUnixTs` is older than 8 days (the server keeps offline PMs for 7) or more than 24 h in the future: `SYSTEM: [!] Mensaje privado de <user> descartado (marca de tiempo fuera de rango).`
3. Drops a `msgId` already seen from that peer as a replay: `SYSTEM: [!] Mensaje privado repetido de <user> descartado (reenvio).` Control messages are dropped silently.
4. Otherwise records the ID before showing or acting on the message, and shows the PM with `senderUnixTs`, which is authenticated, instead of the server's `ts`.

Seen IDs are kept per (local user, peer), at most 5000 per peer. When the oldest is evicted, its timestamp becomes the peer's watermark, and anything with `senderUnixTs <= watermark` is rejected, so eviction never reopens a replay window. They are stored in `river_seen_ids.txt` as append-only lines `S <me> <peer> <msgId> <ts>` and `W <me> <peer> <watermark>`, compacted on load or when the file grows. Entries older than 8 days are pruned.

Key changes. When a fetched key's fingerprint differs from the pinned one, the client does not re-pin. It logs `[!] La clave de <user> cambio (huella <fp>). Verificala por otro canal. Usa /trust <user> para aceptar la nueva clave.` and marks the peer as unverified. While the peer is unverified:

- pending and new outgoing PMs, outgoing attachment control and uploads requested by that peer are held (bounded), with a `SYSTEM:` line saying so;
- incoming PMs still open with the new key but are shown with the prefix `[clave no verificada] `;
- an `@attachmeta` from that peer fails the transfer.

`/trust <user>` pins exactly the fingerprint shown in the warning and sends what was held. It fetches the key again first if it is no longer cached, and if the key changed again the cycle repeats. The unverified state is not stored: the pin file still holds the old fingerprint, so the change is detected again after a restart.

Key directory use. Received PMs whose sender key is unknown are buffered (256 per sender, 2000 in total) until the `KEY:` reply arrives. KEY_GET requests made while processing incoming lines are batched (60 ms window or 50 names) into `[KEY_GET]:<u1>,<u2>,...` lines of at most 50 names. Requests from the user (sending a PM, `/fingerprint`) go out at once, one name per line. If the server answers a list as a single name (`KEY:<a,b>:-`), the client falls back to one name per line. After `SYSTEM: LIMITE DE CONSULTAS DE CLAVES EXCEDIDO.` the unanswered names stay pending and are asked again 61 s later.

Attachments. At most 2 uploads run at once, one per (requester, id). Duplicates of a running or queued request are ignored. Up to 8 wait in a queue. Beyond that, the owner answers `@attacherr|<id>|<b64("Ocupado, reintenta")>`. Received files go to `attachments_cache/<hex(SHA256(owner|id))[:24]>_<sanitized name>`. `.part` files are created exclusively (O_EXCL), with a unique `<target>.<n>.part` on collision. The GUI hands a received file to the system ("Open") only when its local path has an extension that matches its kind (image: png jpg jpeg gif bmp webp; video: mp4 mkv webm mov avi m4v). Otherwise it offers only "Save As", with a `SYSTEM:` warning.

Reconnects. Fatal auth errors (bad server signature, missing AUTH_OK, `CLIENTE OBSOLETO`, a banner without `PROTO=2`, an unusable challenge) stay on screen until the user submits a new login, and the next reconnect waits 30 s (a new login cancels the wait). `SYSTEM: TIEMPO DE AUTENTICACION AGOTADO.` and `SYSTEM: LIMITE DE TRAFICO EXCEDIDO.` are shown, and the client waits 5 s before reconnecting. `PING` is only sent after a verified `AUTH_OK`.

## 5. Other

- `PING`/`PONG` in both directions.
- Client link liveness: the socket receive timeout (10 s) is only a polling interval, because an idle link is not a dead one. Once authenticated, the client sends its own `PING` after 45 s without any frame (the `PONG` is not shown) and closes and reconnects only after 90 s without a single frame. A `recv()`/`send()` interrupted by a signal (EINTR) is retried and never treated as a link failure, and client sockets are close-on-exec. `THE_RIVER_CLIENT_LINK_TIMEOUTS=<poll>,<keepalive>,<dead>` (seconds) overrides these values. It exists only for `tests/e2e_client_tests.cpp`.
- Client configuration: only `THE_RIVER_ONION` is required. `THE_RIVER_AES_KEY` is required by the server only.
- `client_runtime.log` is written only with `THE_RIVER_CLIENT_LOG=1`. It never contains message contents, credentials or raw unhandled lines.

## 6. Two-factor authentication

TOTP per RFC 6238: HMAC-SHA1, 6 digits, 30 s steps, 160-bit secret (`common/totp.h`). Server side: `src/server/handlers/two_factor_handlers.cpp`.

### Login

```
S: AUTH_OK:<serverSignatureB64>
S: SYSTEM: 2FA REQUIRED.
C: [AUTH_TOTP]:<6 digits>
 | [AUTH_TOTP]:backup:<code>
 | [AUTH_TOTP]:resume:<token>
S (wrong): SYSTEM: CODIGO 2FA INCORRECTO.
S (ok):    [SYSTEM: Codigo de respaldo usado. Quedan <n>.]     (backup code only)
           RESUME:<token>
           then the normal login sequence (ACCESO CONCEDIDO, SESSION, history, ...)
           or SYSTEM: FIRST LOGIN. CHANGE REQUIRED.
```

- `SYSTEM: 2FA REQUIRED.` is sent only for accounts with 2FA enabled, right after `AUTH_OK`. The client must verify the server signature in `AUTH_OK` before sending any code, so a fake server never gets one.
- A code is accepted for the current step ±1 (30 s each side). Each step works only once: the server stores the last accepted step and refuses it and every earlier one (replay guard).
- Backup codes: 10 characters, shown as `xxxxx-xxxxx`. Case, `-` and spaces are ignored. Each works once. The server stores only hashes.
- A wrong code, backup code or resume token counts as a failed login in the per-user throttle used for passwords (see "Login failure policy"). The third wrong answer on one connection is followed by closing it.
- The connection has 120 s after `AUTH_OK` to complete this step. After that the server sends `SYSTEM: TIEMPO DE AUTENTICACION AGOTADO.` and closes. Until the step is done the connection is still unauthenticated: the 20-line pre-auth limit applies, `PING` is not answered and binary frames close the connection.
- `RESUME:<token>` is a single-use token for automatic reconnects. It is 64 hex characters, valid for 12 h and bound to the user and the HWID of the connection. The server stores only its hash. On a dropped link the client answers `2FA REQUIRED` with `[AUTH_TOTP]:resume:<token>` once, and each successful 2FA login sends a new token. The client keeps it in memory only. Tokens are revoked by `[LOGOUT]` (this user and HWID), a kick, `/revokedevice`, a HWID ban (that HWID), `/passwd`, `/2fa off`, `/reset2fa` and `/deluser`.

### Setup and removal (authenticated session)

```
C: [TOTP_SETUP]
S: TOTP_SETUP:<base32 secret>
       (or SYSTEM: 2FA ya esta activa. Usa /2fa off para desactivarla.)
C: [TOTP_CONFIRM]:<6 digits>
S: TOTP_BACKUP:<c1>,<c2>,...,<c8>
   RESUME:<token>
   SYSTEM: 2FA ACTIVADA.
       (wrong code: SYSTEM: CODIGO 2FA INCORRECTO.  before setup: SYSTEM: Primero usa /2fa on.)
C: [TOTP_DISABLE]:<6 digits>   or   [TOTP_DISABLE]:backup:<code>
S: SYSTEM: 2FA DESACTIVADA.     (or SYSTEM: CODIGO 2FA INCORRECTO.)
C: [LOGOUT]
       (no answer; revokes the resume tokens of this user and HWID)
```

- The secret from `[TOTP_SETUP]` exists only in that connection until it is confirmed. The client shows it as a QR code for `otpauth://totp/TheRiver:<user>?secret=<base32>&issuer=TheRiver&digits=6&period=30` and as text.
- `RESUME:` is sent before the `2FA ACTIVADA` notice, so a client that reacts to the notice already has the token.
- The secret is stored encrypted with `THE_RIVER_AES_KEY`. If that key changes, stored secrets can no longer be opened. 2FA fails closed: the account still requires the second factor, codes are refused, backup codes (stored as hashes) still work, and `/reset2fa` clears it so the user can enroll again.

### Admin policy

An admin account without 2FA gets `SYSTEM: Activa 2FA antes de usar comandos de admin: /2fa on` for every admin command except `/help`. `[TOTP_SETUP]`/`[TOTP_CONFIRM]` are not admin commands, so they still work. Setting `THE_RIVER_ADMIN_2FA=optional` in the server's environment lifts the requirement (for recovery). `/reset2fa <user>` turns 2FA off for any account.

## 7. Device keys

Each installation has an Ed25519 key (`common/device_key.h`) in `river_device.key`: the text `river-device-v1`, a newline, and the base64 private seed. It is created on first use, atomically and with mode 0600, and an existing file that is invalid is never overwritten. One key serves every account used on that installation. Server side: `AuthorizeDevice` in `src/server/handlers/auth_handlers.cpp`.

### Wire format

```
C: [AUTH_PROOF]:<user>:<hwid>:<combinedNonce>:<proofB64>[:<devicePubB64>:<deviceSigB64>[:<enrollCode>]]
```

- `devicePubB64` is the 32-byte public key. `deviceSigB64` is the 64-byte Ed25519 signature over `"river-device-v1|" + AuthMessage`, where AuthMessage is the SCRAM message of 1.1. The signature covers both nonces, so it cannot be replayed in another login.
- `enrollCode` is the one-time code from `/newdevice`, in the same `xxxxx-xxxxx` format as backup codes. Clients send it only when the user typed one.
- A proof with 4 fields (old clients), or with a device signature that does not verify, is treated as having no device. It is accepted only while the account has no registered device, and then the old HWID binding applies: a HWID different from the recorded one gets `SYSTEM: HWID NO RECONOCIDO.` (except for admins).

### Decision (after the SCRAM proof verifies)

1. A banned HWID is refused with `SYSTEM: ACCESO BLOQUEADO.` (except for admins).
2. A device already registered for the account is accepted, and its last-use time is updated.
3. If the account has no device yet, the device is registered.
4. Otherwise a valid, unexpired enrollment code for this user registers the device and is consumed.
5. Anything else gets `SYSTEM: DISPOSITIVO NO AUTORIZADO.` with no `AUTH_OK`. This counts as a failed attempt in the throttle, as do the other refusals of a correct password.

When a device is registered (steps 3 and 4), `AUTH_OK` is followed by `SYSTEM: Equipo registrado para <user> (huella <fp>).`, where the fingerprint has the same format as the E2E key fingerprints. When a device key is used, the HWID is still recorded (if none is recorded yet) for bans, but it no longer decides whether a login is admitted.

### Admin commands

- `/newdevice <user>`: one-time enrollment code, valid for 7 days, shown only to the admin who asked. The server stores only its hash.
- `/devices <user>`: fingerprint, date added, last use.
- `/revokedevice <user> <fingerprint>`: removes the device and kicks the user's sessions. Other devices simply log in again.
- `/whois <user>` shows `equipos=<n>` and `2fa=si|no`.

## Implementation notes (server)

Choices the text above leaves open. Clients can rely on them.

- v1 lines (`[LOGIN_INIT]:`, `[LOGIN_PROOF]:`, `[CHANGE]:`) and an `[AUTH_START]` whose version field is not `2` get `SYSTEM: CLIENTE OBSOLETO. Actualiza al protocolo 2.`, and the server then closes the connection.
- AUTH_START validation: the user name must pass `IsValidUsername` (3 to 24 characters from `A-Z a-z 0-9 _ -`). The hwid must be 1 to 128 characters without control characters, `:` or `|`. The clientNonce must be exactly 32 hex characters. Otherwise the answer is `SYSTEM: CREDENCIALES INCORRECTAS.` with no challenge. The server part of the nonce is 32 lowercase hex characters. Only one challenge is pending per connection (a new `AUTH_START` replaces it), and it is single use: any `AUTH_PROOF` consumes it, whether it succeeds or not. `AUTH_START`/`AUTH_PROOF` are ignored once the connection has received `AUTH_OK`.
- Fake challenge: salt = the first 16 bytes (32 hex) of `HMAC-SHA256(secret, "river-fake-salt|" + user)`. `secret` is 32 random bytes generated once and stored in the database (`server_settings`, key `fake_salt_secret`), so fake salts survive restarts just like real ones. iter = 210000, the same as every credential the server creates or migrates. A stored value that is not a valid `scram-sha256$` credential is treated like an unknown user.
- `AUTH_OK` is sent only when the proof verifies and the account policy admits the login (section 7). A correct proof that the policy refuses gets only the refusal notice.
- Login sequence (normal): `AUTH_OK`, the optional device notice, the 2FA step if enabled (section 6), then `SYSTEM: ACCESO CONCEDIDO.`, `SESSION:<id>`, `HISTORY_BEGIN:<n>` (always sent, even with `n = 0`), `n` × `HIST:`, `HISTORY_END`, the queued `PM2:` lines, and finally the room broadcast `<user> se unió` and `[USERS]:...`. After `[CHANGE2]` the same sequence follows `SYSTEM: ACTUALIZADO.` (no second `AUTH_OK`). Room `MSG:` and `PM2:` lines are strictly ordered relative to this block: none is lost or duplicated. Other broadcasts (`KEY_CHANGED`, `ATTACH2`, `[USERS]`, announcements) can arrive anywhere, so clients must accept any line at any time.
- CHANGE2: iter must be exactly 210000, because any other value would make the account's challenge distinguishable from a fake one. Salt is 16 to 64 bytes in hex. storedKey and serverKey are exactly 64 hex characters (upper case accepted, stored lower case). It is refused for admins, for reserved names and when the new name is taken in any letter case (see Usernames). The renamed account starts with no public key and no queued PMs. On failure the answer is `SYSTEM: ERROR ACTUALIZANDO USUARIO.`, and the connection stays in first-login state and may retry.
- KEY_SET: the key must decode to exactly 32 bytes, otherwise `SYSTEM: CLAVE PUBLICA RECHAZADA.` `KEY_CHANGED:<user>` is broadcast to all authenticated clients, sender included, whenever the stored value changes, including the first publication (so peers waiting for a key learn that it exists). Publishing the same key again only answers `SYSTEM: CLAVE PUBLICA REGISTRADA.`
- KEY_GET for a name that is not a valid user name answers `KEY:<name>:-`, or nothing if the name contains `:`, `|` or control characters. Batch form: `[KEY_GET]:<user1>,<user2>,...`, comma-separated with no spaces, at most 50 names. Names after the 50th are ignored and empty names are skipped. It is answered with one `KEY:<name>:<pubkeyB64>` or `KEY:<name>:-` line per name, in request order (duplicates are answered each time). `[KEY_GET]:<user>` is a batch of one. KEY_GET has its own budget of 600 names per minute and does not count toward the 120 lines/min limit. Names beyond the budget are not answered, and the first excess in a minute gets one `SYSTEM: LIMITE DE CONSULTAS DE CLAVES EXCEDIDO.` (the connection stays open).
- Base64: every b64 field is decoded strictly and relayed or stored re-encoded in canonical form.
- MSG: invalid base64 or empty text gets `SYSTEM: MENSAJE RECHAZADO.`, and more than 8192 decoded bytes gets `SYSTEM: MENSAJE DEMASIADO GRANDE.` Text starting with `/` is never broadcast or stored. From an admin it is run as an admin command (`kAdminRoutes`). From anyone else it gets `SYSTEM: Comando no disponible. Usa /help para ver los comandos.` The sender also receives its own `MSG:` broadcast. `room_history.body` stores `SealPayload(textB64)`.
- PM2 / PMX: the envelope must decode to 64 to 16384 bytes and the recipient must pass `IsValidUsername`, otherwise `SYSTEM: MENSAJE PRIVADO RECHAZADO.` Messages are delivered as `PM2:<from>:<ts>:<env>` or `PMX:<from>:<ts>:<env>`.
  - Offline recipient, PM2: the message is queued (`SYSTEM: Mensaje privado en cola para <user>.`). The queue is full at 200 messages for that recipient, or at 50 for that recipient from this sender (so one user cannot fill someone else's queue). When it is full, the answer is `SYSTEM: Cola de mensajes privados llena para <user>.`, the new message is refused and older ones are kept.
  - Offline recipient, PMX: `SYSTEM: Usuario '<user>' no conectado.`
  - Unknown recipient (both): `SYSTEM: Usuario '<user>' no encontrado.`
  - Queued PMs keep their original `ts`. They are delivered once (deleted when read at login, even if that connection then drops) and expire after 7 days. `offline_pm.envelope` holds the envelope b64 as received.
- ATTACH2: id of 1 to 80 characters, with no `:`, `|` or control characters. kind is `image`, `video` or `file`. The name is non-empty, at most 1024 bytes decoded. The MIME type is at most 255 bytes decoded and may be empty. The size is decimal, 1 byte to 12 MiB. Invalid offers get `SYSTEM: ADJUNTO RECHAZADO.`, and a line over 16 KiB gets `SYSTEM: ADJUNTO RECHAZADO POR TAMANO.` Offers are broadcast to everyone, sender included.
- Chunks: the envelope must be 64 to 64 KiB + 64 bytes, otherwise `SYSTEM: ADJUNTO RECHAZADO.`
- Rate limits, per connection and per minute:
  - `MSG`, `PM2` and `PMX` share a budget of 60 (admin commands sent as `MSG` count too). Over it: `SYSTEM: LIMITE DE MENSAJES EXCEDIDO.`
  - `ATTACH2`: 12. Over it: `SYSTEM: LIMITE DE ADJUNTOS EXCEDIDO.`
  - Chunks: 1200. Over it: `SYSTEM: ADJUNTO RECHAZADO.`
  - Text lines: 120, counting every line except `[KEY_GET]`, including empty lines, `PING`/`PONG` and frames of unknown type.
  - KEY_GET: 600 names (above).
  - Frames of any type: 2400.
  - Exceeding the line or frame budget gets `SYSTEM: LIMITE DE TRAFICO EXCEDIDO.` and closes the connection. A text line over 64 KiB gets `SYSTEM: LINEA DEMASIADO GRANDE.`
- Schema migrations (`PRAGMA user_version`), each run at start-up inside the `InitSchema` transaction:
  - 1 → 2: every `pbkdf2-sha256$...` row is converted. A row that cannot be parsed is left as it is and logged (that account needs `/passwd`); it does not stop start-up. The credential column keeps its v1 name, `password_hash`.
  - 2 → 3: table `server_settings(key PK, value)` (the fake-salt secret) and the unique index `idx_users_username_nocase ON users(username COLLATE NOCASE)`. If the database already holds names that differ only in case, they are logged and kept (each still logs in with its exact name) and the index is not created. The case-insensitive check in the application still prevents new variants. Existing accounts with reserved names are logged.
  - 3 → 4: `user_totp`, `totp_backup_codes`, `resume_tokens`.
  - 4 → 5: `user_devices`, `device_enrollments`. Existing accounts start with no devices and register one on their next login with a device key.
- `/whois <user>` shows status, HWID, `huella=<fingerprint>` (or `huella=-`), `equipos=<n>` and `2fa=si|no`.
- Usernames are unique regardless of ASCII case: `Alice` cannot be created while `alice` exists. Login, PM routing, KEY_GET and admin commands still match the exact stored spelling. Reserved names, compared without case and refused for `[CHANGE2]` and never generated by `/newuser`: `admin`, `system`, `server` and the configured `THE_RIVER_ADMIN_USER`.
- Connection admission and deadlines:
  - At most 256 connections. A connection is pre-auth until it receives `AUTH_OK`, and at most 64 can be pre-auth at once.
  - When a new connection arrives and either cap is reached, the server closes the oldest pre-auth connection, with no notice, to make room. Pre-auth floods therefore cannot lock out real logins. Only when every slot is held by connections past `AUTH_OK` is the newcomer refused, with `SYSTEM: SERVIDOR SATURADO. Intenta mas tarde.`
  - Deadlines: pre-auth connections must get `AUTH_OK` within 30 s of connecting, connections waiting for the 2FA code must finish within 120 s of `AUTH_OK`, and first-login connections must complete `[CHANGE2]` within 10 min of `AUTH_OK`. Otherwise the server sends `SYSTEM: TIEMPO DE AUTENTICACION AGOTADO.` and closes. The heartbeat thread enforces this with 1 s resolution.
  - Until the session is established (that is, also during the 2FA step), `PING` is not answered, any non-text frame closes the connection, and at most 20 lines may be sent in total.
  - The server PINGs first-login connections every 30 s, like authenticated ones.
- Login failure policy: a valid proof is never refused or delayed because of earlier failures, so nobody can lock out another account, the admin's included. Failures are throttled instead. A failure is a wrong proof, a malformed or expired `AUTH_PROOF`, an unknown user, a correct password refused by the policy (`ACCESO BLOQUEADO`, `HWID NO RECONOCIDO`, `DISPOSITIVO NO AUTORIZADO`) or a wrong 2FA answer.
  - Each connection may fail at most 3 proofs, and separately 3 2FA answers. The third failure answer is followed by closing the connection.
  - After 5 failures for one user name (case-insensitive) within 15 min, every further failed answer for that name is delayed by 1 s per extra failure, up to 5 s.
  - When more than 60 proofs fail server-wide in one minute, every failed answer is delayed by at least 2 s.
  - The per-user table is bounded (4096 entries; the least recently failed is evicted first) and the heartbeat prunes entries idle for 15 min. There is no lock keyed on origin or HWID, since the HWID is supplied by the client.
- /newuser creates the next free `userN`, skipping names taken in any case.
  - If `THE_RIVER_NEW_USER_PASSWORD` is unset (recommended), the account gets a random one-time initial password: 16 characters from `A-Z a-z 2-9` without `I O l o 0 1`. Only the admin connection that asked receives `SYSTEM: NUEVO USUARIO: userN / clave inicial: <password> (de un solo uso; ...)`. The password is never logged, audited or shown again.
  - If it is set (legacy), every new account shares it, the reply is `SYSTEM: NUEVO USUARIO: userN / clave inicial definida por THE_RIVER_NEW_USER_PASSWORD`, and the server logs a warning at start-up.
- Kicks, bans, session replacement and heartbeat reaping act on the connection object captured under the session lock, never on a raw descriptor. A reused descriptor can therefore never receive another connection's kick.
