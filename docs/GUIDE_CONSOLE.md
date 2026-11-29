# Instalación rápida (copiar y pegar)

Estos bloques descargan el cliente, crean la configuración y lo arrancan.

Antes de empezar, ten en cuenta que la última release publicada (v1.0.3) todavía habla el protocolo 1, y un servidor actual la rechaza con `CLIENTE OBSOLETO`. Los enlaces de abajo apuntan siempre a la release más reciente (`releases/latest`). Mientras no haya una release con protocolo 2, compila el cliente desde el código (ver el [README](../README.md#build)).

## Linux

```bash
# 1. Carpeta de trabajo y descarga
mkdir -p ~/TheRiverChat && cd ~/TheRiverChat
curl -LO https://github.com/jhulio435m/the_river/releases/latest/download/the_river_client_linux.zip

# 2. Extraer y dar permisos
unzip -o the_river_client_linux.zip
chmod +x the_river_client tor_bin/tor

# 3. Configuración: el cliente solo necesita la dirección .onion
mkdir -p tor_data
printf "THE_RIVER_ONION=<tu-direccion>.onion\n" > tor_data/runtime.env

# 4. Arrancar
./the_river_client
```

## Windows (PowerShell)

```powershell
# 1. Carpeta de trabajo
New-Item -ItemType Directory -Force -Path "$HOME\TheRiverChat"
cd "$HOME\TheRiverChat"

# 2. Descarga y extracción
Invoke-WebRequest -Uri "https://github.com/jhulio435m/the_river/releases/latest/download/the_river_client_windows.zip" -OutFile "client.zip"
Expand-Archive -Path "client.zip" -DestinationPath "." -Force

# 3. Configuración: el cliente solo necesita la dirección .onion
New-Item -ItemType Directory -Force -Path "tor_data"
@'
THE_RIVER_ONION=<tu-direccion>.onion
'@ | Out-File -FilePath "tor_data\runtime.env" -Encoding ascii

# 4. Arrancar
.\the_river_client.exe
```

## Primer acceso

Cuando el cliente muestre que está conectado (la primera vez Tor puede tardar uno o dos minutos), entra con el usuario y la clave inicial que te dio el administrador por un canal privado. El cliente te pedirá un nombre nuevo y una clave de al menos 12 caracteres.

El primer equipo con el que entras queda registrado para tu cuenta. Para usar la cuenta en otro equipo necesitas un código de alta que te da el administrador, y que se escribe en el campo «Código de alta» de la pantalla de acceso. Después puedes activar la verificación en dos pasos con `/2fa on`. La [guía de uso](GUIDE_USAGE.md) lo explica.

## Archivos locales

El cliente crea estos archivos en la carpeta desde la que lo arrancas. Haz copia de seguridad de los tres primeros:

- `river_identity_<usuario>.key`: tu clave de identidad para los mensajes privados, cifrada con tu contraseña. Si la pierdes, se genera otra y tus contactos ven el aviso `[!] La clave de <usuario> cambio`.
- `river_device.key`: la clave de este equipo, con la que se firma cada inicio de sesión. Si la pierdes, necesitas un código de alta nuevo.
- `river_known_keys.txt`: las huellas de tus contactos, fijadas la primera vez que las ves.
- `river_client.cfg`: preferencias de la interfaz. Se puede borrar.
- `.the_river_machine_id`: el HWID de este equipo.

Comprueba las huellas con tus contactos por otro canal: `/fingerprint` muestra la tuya y `/fingerprint <usuario>` la de otra persona.

## Problemas frecuentes

- No conecta: comprueba que tienes internet. La primera vez Tor tarda en abrir el circuito.
- Para diagnosticar, arranca con `THE_RIVER_CLIENT_LOG=1 ./the_river_client`. Así se genera `client_runtime.log`, que no contiene mensajes ni claves.
- `Servidor incompatible (se requiere protocolo 2)` o `CLIENTE OBSOLETO`: el cliente y el servidor son de versiones distintas. Ambos tienen que hablar el protocolo 2.
- `DISPOSITIVO NO AUTORIZADO`: la cuenta ya tiene otro equipo registrado. Pide un código de alta al administrador.
- Faltan librerías en Linux: instala `libglfw3`, `libssl` y `libgl1` (los nombres cambian según la distribución).
