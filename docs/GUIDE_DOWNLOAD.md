# Descarga

Los binarios están en la página de [releases](https://github.com/jhulio435m/the_river/releases/latest):

- `the_river_client_windows.zip`: el cliente (`the_river_client.exe`) junto con Tor para Windows.
- `the_river_client_linux.zip`: el cliente para Linux x86_64 junto con Tor y sus librerías (`tor_bin/`).

Ten en cuenta que la última release publicada (v1.0.3) es del protocolo 1. Un servidor actual habla el protocolo 2 y rechaza esos clientes con `CLIENTE OBSOLETO`. Mientras no haya una release nueva, compila el cliente desde el código (ver el [README](../README.md#build)). Cliente, consola de administración y servidor tienen que actualizarse a la vez.

## Windows

1. Descarga `the_river_client_windows.zip` y descomprímelo en una carpeta.
2. Configura la dirección `.onion` (`THE_RIVER_ONION`) como explica la [guía de uso](GUIDE_USAGE.md). No necesitas `THE_RIVER_AES_KEY`.
3. Abre `the_river_client.exe`.

## Linux

```bash
unzip the_river_client_linux.zip -d the_river
cd the_river
chmod +x the_river_client tor_bin/tor
```

Después configura la dirección `.onion` siguiendo la [guía de uso](GUIDE_USAGE.md).

## Termux (Android)

En Android se compila en el propio dispositivo:

```bash
bash scripts/install_termux_dependencies.sh
bash scripts/run_termux_client.sh --rebuild --start-tor
```

Los detalles están en [TERMUX_SETUP.md](TERMUX_SETUP.md).

## Al actualizar o mover el cliente

Copia de la carpeta anterior `river_identity_<usuario>.key`, `river_device.key` y `river_known_keys.txt`, y también `river_client.cfg` si quieres conservar tus preferencias.

- Sin el archivo de identidad se genera una clave nueva y tus contactos ven un aviso de cambio de clave.
- Sin `river_device.key` el servidor ve un equipo nuevo, y tendrás que pedir un código de alta al administrador.
