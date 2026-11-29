# The River en Termux

El cliente gráfico se compila dentro de Termux y se muestra con Termux:X11. No es una APK nativa: es el mismo cliente de escritorio (GLFW + OpenGL + Dear ImGui) con un punto de entrada y unos adaptadores propios para Android.

## Requisitos

- Termux y la app Android Termux:X11 (desde su [release nightly oficial](https://github.com/termux/termux-x11)).
- Los paquetes que instala `scripts/install_termux_dependencies.sh`: `x11-repo`, `clang`, `pkg-config`, `make`, `git`, `glfw`, `mesa`, `mesa-dev`, `libglvnd-dev`, `dbus`, `termux-api`, `tor` y `termux-x11-nightly`. El script también ejecuta `termux-setup-storage`.
- La app Termux:API, para el selector de archivos, el portapapeles y abrir adjuntos.

## Instalación

Desde la raíz del repositorio:

```bash
bash scripts/install_termux_dependencies.sh
```

Después instala a mano la app Termux:X11.

## Configuración

El cliente solo necesita la dirección `.onion` del servidor. No uses `THE_RIVER_AES_KEY` en el cliente, porque es exclusiva del servidor.

```bash
mkdir -p tor_data
printf 'THE_RIVER_ONION=%s\n' '<tu-direccion>.onion' > tor_data/runtime.env
```

Opciones:

- `THE_RIVER_CLIENT_LOG=1` genera `client_runtime.log` para diagnóstico, sin mensajes ni credenciales.
- `THE_RIVER_TOR_PROXY_PORT` cambia el puerto SOCKS de Tor (por defecto 9050).

El cliente crea sus archivos en la carpeta desde la que se ejecuta. Copia estos tres fuera de Termux antes de reinstalarlo o de borrar sus datos:

- `river_identity_<usuario>.key`: tu clave de identidad para los mensajes privados, cifrada con tu contraseña. Si se pierde, se genera otra y tus contactos ven un aviso de cambio de clave.
- `river_device.key`: la clave de este equipo, que firma cada inicio de sesión. Si se pierde, necesitas un código de alta nuevo del administrador.
- `river_known_keys.txt`: las huellas de tus contactos.

`river_client.cfg` solo guarda preferencias de la interfaz.

Si tu cuenta ya tiene otro equipo registrado (por ejemplo, tu PC), el móvil cuenta como equipo nuevo. Pide un código de alta al administrador (`/newdevice <usuario>`) y escríbelo en el campo «Código de alta» de la pantalla de acceso. La [guía de uso](GUIDE_USAGE.md) explica esto y la verificación en dos pasos.

Comprueba las huellas con `/fingerprint` y `/fingerprint <usuario>` por otro canal.

## Arranque

```bash
bash scripts/run_termux_client.sh --rebuild --start-tor
```

El script:

1. ejecuta `scripts/start_termux_x11.sh`, que exporta `DISPLAY=:1`, abre la app Termux:X11 y arranca el servidor `termux-x11`;
2. con `--start-tor`, arranca `tor --SocksPort 9050 --DataDirectory ~/.the_river/tor-data` en segundo plano si no estaba en marcha;
3. con `--rebuild`, o si no existe el binario, compila con `scripts/build_client_termux.sh`;
4. arranca `the_river_client`.

Si prefieres gestionar Tor por tu cuenta:

```bash
tor --SocksPort 9050 --DataDirectory "$HOME/.the_river/tor-data"
```

Y en otra sesión:

```bash
bash scripts/run_termux_client.sh --rebuild
```

Sin `--start-tor`, el cliente intenta arrancar `tor` por su cuenta cuando no encuentra el proxy en el puerto por defecto, igual que en Linux. Lo más fiable es arrancarlo antes. Si sigue sin haber proxy en `127.0.0.1:9050` (o en `THE_RIVER_TOR_PROXY_PORT`), el cliente muestra un error que te dice que arranques Tor.

## Qué cambia respecto al escritorio

El código específico de Termux está separado del de Linux:

- `apps/client/ui_termux.cpp`: punto de entrada. Busca las fuentes en el prefijo de Termux y usa `termux-clipboard-get` y `termux-clipboard-set` para el portapapeles.
- `src/client/file_picker_termux.cpp`: el selector de archivos usa `termux-storage-get`.
- `src/client/platform_open_termux.cpp`: abre imágenes, vídeos y adjuntos con `termux-open`.

La interfaz y la lógica del chat son las mismas en todas las plataformas. Cuando la ventana mide menos de 720 px de ancho, la interfaz pasa a una vista compacta en cualquier plataforma:

- la lista de usuarios se convierte en un panel que se abre con un botón;
- los adjuntos se abren con un solo toque en lugar de doble clic;
- la cabecera y el pie se simplifican, y los botones son más grandes.

Para mantener esa separación, no metas ramas de Termux en `ui_glfw.cpp` ni en `file_picker_linux.cpp`: las diferencias de plataforma van en sus propios archivos.

## Problemas frecuentes

- Falla el selector de archivos: ejecuta `termux-setup-storage` y comprueba que existe `termux-storage-get` (paquete `termux-api` y app Termux:API).
- No aparece la ventana: vuelve a ejecutar `bash scripts/start_termux_x11.sh` y comprueba que la app Termux:X11 está instalada.
- No conecta: comprueba que `tor` está en marcha y escucha en `127.0.0.1:9050`.
- `scripts/build_client_termux.sh` no encuentra el compilador: exporta `CC=clang` y `CXX=clang++`, o usa `bash scripts/run_termux_client.sh --rebuild`, que ya los exporta.
- Puntos que dependen del dispositivo: el acceso al almacenamiento de Android, el portapapeles en Termux:X11 y que Android cierre Termux o Tor en segundo plano.

## Referencias

- Termux:X11: https://github.com/termux/termux-x11
- Paquetes de Termux: https://github.com/termux/termux-packages
