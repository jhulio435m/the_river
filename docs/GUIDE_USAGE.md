# Guía de uso

## Configuración

El cliente solo necesita la dirección `.onion` del servidor. No usa `THE_RIVER_AES_KEY`, que es una clave exclusiva del servidor. Si alguien te la pide para conectarte, desconfía.

En la carpeta del cliente, crea `tor_data/runtime.env` con este contenido:

```env
# Dirección .onion del servidor (te la da el administrador)
THE_RIVER_ONION=<tu-direccion>.onion
```

También puedes exportar `THE_RIVER_ONION` como variable de entorno. Con `THE_RIVER_CLIENT_LOG=1` (solo como variable de entorno) el cliente escribe un log de diagnóstico, `client_runtime.log`, que nunca contiene mensajes, credenciales ni claves.

## Arranque

- Windows: `the_river_client.exe`.
- Linux: `./the_river_client`.

Si no hay un Tor escuchando en `127.0.0.1:9050`, el cliente intenta arrancar el que viene en `tor_bin/` (en Linux, si no está, el `tor` del sistema). La primera conexión puede tardar hasta dos minutos mientras Tor abre el circuito.

## Primer acceso

Entra con el usuario y la clave inicial que te dio el administrador. El cliente te pide un nombre y una clave nueva de al menos 12 caracteres. La clave nunca viaja por la red: el cliente solo envía un verificador SCRAM.

## Equipos (clave de dispositivo)

Cada instalación del cliente tiene su propia clave, `river_device.key`, que se crea la primera vez y firma cada inicio de sesión. Funciona como una clave SSH sin contraseña.

- El primer equipo con el que entras queda registrado para tu cuenta sin hacer nada más. El servidor lo confirma con `Equipo registrado para <usuario> (huella ...)`.
- Para entrar desde otro equipo (otro PC, el móvil, una reinstalación sin copia de `river_device.key`), pide al administrador un código de alta. Es de un solo uso y vale 7 días. Cuando el servidor no reconoce el equipo, responde `DISPOSITIVO NO AUTORIZADO` y la pantalla de acceso muestra el campo «Código de alta». Escribe ahí el código y vuelve a entrar con tu usuario y tu clave. La consola de administración pide el código en ese mismo momento.
- `/fingerprint device` muestra la huella de este equipo. Es la que el administrador ve en `/devices`.

## Verificación en dos pasos (2FA)

Es opcional para los usuarios y obligatoria para los administradores. Funciona con Aegis, 2FAS, Google Authenticator, Authy o cualquier app TOTP. El servidor no necesita tu teléfono ni ninguna cuenta en esas apps.

1. Escribe `/2fa on`. El cliente muestra un código QR y la misma clave en texto (Base32), por si prefieres escribirla a mano.
2. Escanéalo con la app y escribe el código de 6 dígitos que muestra.
3. El servidor te muestra 8 códigos de respaldo. Guárdalos en un lugar seguro: cada uno sirve una sola vez y no se vuelven a mostrar.

A partir de entonces, después de la clave el cliente pide el código de la app. Si no tienes el teléfono a mano, marca «Usar un código de respaldo». Si la conexión se corta, el cliente vuelve a entrar sin pedirte el código. Para eso usa un testigo de un solo uso que guarda solo en memoria, que caduca a las 12 horas y se renueva en cada reconexión. `/logout` lo anula.

Para desactivarla: `/2fa off <código>` (sirve un código de la app o uno de respaldo). Si perdiste el teléfono y los códigos de respaldo, pide al administrador que ejecute `/reset2fa <usuario>`.

## Comandos del cliente

- `/msg <usuario> <texto>` (o `/pm`, `/w`): mensaje privado cifrado de extremo a extremo. Si el destinatario está desconectado, el servidor lo guarda cifrado y se lo entrega en su próximo acceso (como mucho 7 días).
- `/r <texto>`: responde a la última conversación privada.
- `/fingerprint` muestra tu huella y `/fingerprint <usuario>` la de otra persona. Compárala con ella por otro canal (en persona, por llamada).
- `/trust <usuario>`: acepta la clave nueva de alguien después de comprobar su huella. Hasta entonces, los mensajes para esa persona quedan retenidos.
- `/2fa on`, `/2fa off <código>`: ver la sección anterior.
- `/users`, `/ping`, `/clear`, `/logout`, `/help`.

Al entrar recibes los últimos 100 mensajes de la sala, marcados como historial y sin notificación.

## Archivos locales

El cliente guarda en su carpeta de trabajo:

- `river_identity_<usuario>.key`: tu clave de identidad para los mensajes privados, cifrada con tu contraseña. Si la pierdes, se genera una nueva y tus contactos ven `[!] La clave de <usuario> cambio (huella ...)`.
- `river_device.key`: la clave de este equipo. Si la pierdes, necesitas un código de alta nuevo. Quien tenga una copia de ella y tu clave puede entrar como tú (y si tienes 2FA, además le hace falta el código).
- `river_known_keys.txt`: las huellas de tus contactos, fijadas la primera vez. Si ves un aviso de cambio de clave sin motivo, comprueba la huella antes de usar `/trust`.
- `river_seen_ids.txt`: identificadores de los mensajes privados recibidos, para descartar reenvíos.
- `river_client.cfg`: preferencias de la interfaz.
- `.the_river_machine_id`: el HWID de este equipo.

Haz copia de seguridad de los tres primeros y no los compartas.

## Consola de administración

`the_river_admin` habla el protocolo 2 y solo necesita `THE_RIVER_ONION` y un Tor en marcha. Se conecta por la dirección `.onion`, así que puede ejecutarse en cualquier máquina, no solo en el servidor. No puede enviar ni leer mensajes privados, porque no tiene clave de identidad. Úsala para la gestión y el cliente gráfico para conversar.

```bash
./the_river_admin
```

Pide el usuario y la clave del administrador, y después el código 2FA si está activado.

Hasta que el administrador activa 2FA, el servidor rechaza todos los comandos salvo `/help`. Para activarla en la consola:

1. `/2fa on` dibuja el QR en la terminal y muestra la clave en texto.
2. `/2fa confirm <código>` la confirma y muestra los códigos de respaldo.
3. `/2fa off <código>` la desactiva.

Comandos principales (la lista completa está en el [README](../README.md#admin)):

- `/newuser`: crea la siguiente cuenta `userN` con una clave inicial aleatoria de un solo uso. Solo se muestra en la respuesta al administrador: entrégala al invitado por un canal privado. Si se pierde, usa `/passwd`.
- `/passwd <usuario>`: la consola pide la nueva clave sin mostrarla en pantalla.
- `/newdevice <usuario>`: código de alta para un equipo nuevo de ese usuario (un solo uso, 7 días).
- `/devices <usuario>` y `/revokedevice <usuario> <huella>`: ver y retirar equipos. Retirar uno cierra las sesiones del usuario.
- `/reset2fa <usuario>`: desactiva la 2FA de quien perdió el teléfono y los códigos de respaldo.
- `/whois <usuario>`: estado, HWID, huella, número de equipos y si tiene 2FA.
- `/kick <usuario>`, `/banuser <usuario>`, `/banhwid <hwid>`, `/users`, `/accounts`.

## Recomendaciones

- No compartas `runtime.env`, `river_identity_<usuario>.key` ni `river_device.key`.
- Comprueba las huellas (`/fingerprint`) de tus contactos por otro canal.
- Administrador: cambia la clave inicial (`/passwd <admin>`) y activa 2FA nada más empezar.
- Usa claves de al menos 12 caracteres.
