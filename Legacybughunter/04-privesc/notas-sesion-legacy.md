# Notas de la sesión local como `legacy`

## Identidad y archivos ocultos

```bash
whoami
# legacy

ls -la
# .bash_logout  .bashrc  .cache  .desconectate.txt  .profile  .reto_cyber.sh
```

### `.desconectate.txt`

Mensaje oculto que invita a «desconectarse» / salir del sistema, como la premisa
de Kevin Flynn de aislarse antes de permitir que su creación escape al mundo real.
Es una pista narrativa temática de *Tron*; no se utilizó como vector técnico.

### `.reto_cyber.sh`

Script de Bash con un reto interactivo:

- Pregunta cuántos puertos abiertos tiene la máquina (respuesta: **2**).
- Pregunta si eres «hacker» o «cracker»:
  - con `hacker` asocia el acceso a root;
  - con `cracker` responde que no eres root.
- Incluye temporizador, contraseña y un bucle de tiempo agotado.

La escalada de privilegios documentada en este writeup es la regla de `sudo`
sobre `/usr/bin/env`:

```bash
sudo /usr/bin/env /bin/bash
# root@d4bbacd1683b:/home/legacy#
```

## Enumeración de usuarios

Se revisó `/etc/passwd` para enumerar cuentas locales. Los usuarios con
directorio en `/home` son `flynn`, `legacy` y `tron` (confirmado como root).

## Enumeración como root

```bash
cd /home
ls
# flynn  legacy  tron
```

Mensajes temáticos encontrados:

- **flynn**: «Creé el sistema perfecto». CLU expresa su fanatismo por eliminar
  cualquier error o imperfección en la red.
- **tron**: «Mundo imperfecto». Kevin reflexiona sobre la belleza de lo real
  frente a la fría y rígida utopía digital que intentó construir.
- **legacy**: home del usuario comprometido, con `.desconectate.txt` y
  `.reto_cyber.sh`.
