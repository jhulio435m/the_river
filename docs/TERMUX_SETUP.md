# The River en Termux

## Objetivo

Ejecutar el cliente GUI dentro de `Termux:X11`, con picker/apertura compatibles con Termux y layout compacto para pantallas estrechas.

## Requisitos

- `Termux`
- app Android `Termux:X11`
- paquete `termux-x11-nightly`
- `termux-api`
- `tor` si quieres levantar proxy local en `127.0.0.1:9050`

## Instalacion

Desde la raiz del repositorio:

```bash
bash scripts/install_termux_dependencies.sh
```

Luego instala manualmente la app Android de `Termux:X11` desde su release nightly oficial.

## Configuracion

El cliente solo necesita la direccion `.onion` del servidor (protocolo 2; no uses `THE_RIVER_AES_KEY` en el cliente, es solo del servidor):

```bash
mkdir -p tor_data
printf 'THE_RIVER_ONION=%s\n' '<tu-direccion>.onion' > tor_data/runtime.env
```

Opcional: `THE_RIVER_CLIENT_LOG=1` genera `client_runtime.log` para diagnostico (sin mensajes ni credenciales); `THE_RIVER_TOR_PROXY_PORT` cambia el puerto SOCKS de Tor (por defecto 9050).

Archivos que el cliente crea en la carpeta desde la que se ejecuta (haz copia de seguridad de los dos primeros, sobre todo antes de reinstalar Termux):

- `river_identity_<usuario>.key`: tu clave de identidad E2E, cifrada con tu contraseña. Si se pierde, se genera otra y tus contactos veran un aviso de cambio de clave.
- `river_known_keys.txt`: huellas fijadas (TOFU) de tus contactos.
- `river_client.cfg`: preferencias de la interfaz.

Verifica huellas con `/fingerprint` y `/fingerprint <usuario>` por otro canal.

## Arranque Rapido

```bash
bash scripts/run_termux_client.sh --rebuild --start-tor
```

Si prefieres manejar Tor por separado:

```bash
tor --SocksPort 9050 --DataDirectory "$HOME/.the_river/tor-data"
```

Y en otra sesion:

```bash
bash scripts/run_termux_client.sh --rebuild
```

## Flujo Esperado

1. `start_termux_x11.sh` exporta `DISPLAY=:1` y arranca el companion server.
2. `scripts/build_client_termux.sh` compila `apps/client/ui_termux.cpp` + backends específicos.
3. `file_picker_termux.cpp` usa `termux-storage-get` para importar archivos.
4. `platform_open_termux.cpp` usa `termux-open` para abrir imágenes, videos y adjuntos.

## UX Compacta

- La lista de usuarios pasa a panel colapsable.
- Los adjuntos se abren con un solo tap/click en layout compacto.
- El header y footer se simplifican para no desperdiciar ancho.

## Tor

En Termux no se autolanza Tor desde el binario. Si el cliente no detecta proxy en `127.0.0.1:9050` (o en `THE_RIVER_TOR_PROXY_PORT`), mostrará un error accionable.

## Troubleshooting

- Si el picker falla:
  confirma `termux-setup-storage` y que `termux-storage-get` exista.
- Si la ventana no aparece:
  relanza `bash scripts/start_termux_x11.sh` y verifica que la app Android `Termux:X11` esté instalada.
- Si no conecta por Tor:
  verifica que `tor` esté corriendo y escuchando en `127.0.0.1:9050`.
- Si `scripts/build_client_termux.sh` no encuentra compilador:
  exporta `CC=clang` y `CXX=clang++`, o usa `bash scripts/run_termux_client.sh --rebuild`.

## Referencias

- Termux:X11 oficial: https://github.com/termux/termux-x11
- Termux packages oficial: https://github.com/termux/termux-packages
