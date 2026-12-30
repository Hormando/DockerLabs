# Injection — DockerLabs (Fácil)

> Writeup de resolución de la máquina **Injection** de [DockerLabs](https://dockerlabs.es), plataforma creada por **Mario Álvarez Fernández** («El Pingüino de Mario»). La máquina es obra de **El Pingüino de Mario** y pertenece a la categoría **Hacking Web**.
>
> Laboratorio deliberadamente vulnerable, desplegado en local con Docker y resuelto en un entorno controlado con fines educativos.

| Campo | Detalle |
| :--- | :--- |
| **Máquina** | Injection |
| **Plataforma** | [DockerLabs](https://dockerlabs.es) |
| **Dificultad** | Fácil |
| **Categoría** | Hacking Web |
| **Sistema operativo** | Linux — Ubuntu 22.04.4 LTS (contenedor Docker) |
| **IP objetivo** | `172.17.0.2` |
| **Fecha de resolución** | 30 de diciembre de 2026 |
| **Autor del writeup** | hormando06 |
| **Estado** | Comprometida: acceso inicial como `dylan` y escalada a `root` |
| **Técnicas** | Inyección SQL (bypass de autenticación), bypass de validación client-side con DevTools, enumeración de directorios, SSH, enumeración de bits SUID, escalada con `env` y GTFOBins |

---

## Resumen ejecutivo

La máquina expone tres servicios: **SSH (22/tcp)**, **HTTP (80/tcp)** y **MySQL/MariaDB (3306/tcp)**. El servidor web es un Apache con PHP que sirve un panel de login en `index.php`. La enumeración de directorios con Gobuster solo confirma `index.php` y varias rutas con código `403`; no hay endpoints ocultos que aporten credenciales.

El nombre de la máquina («Injection») y el formulario de acceso orientan hacia una **inyección SQL**. Introduciendo el payload `' or 1=1-- -` en el campo de usuario se logra un **bypass de autenticación**: la condición `1=1` siempre es verdadera y el comentario `-- ` anula la comprobación de la contraseña. Para poder enviar el formulario con la contraseña vacía se eliminó el atributo HTML `required` desde el Inspector del navegador y, como paso cosmético, se cambió `type="password"` por `type="text"`.

La respuesta muestra en claro las credenciales del usuario **Dylan**: `KJSDFG789FGSDF78`. Esas credenciales funcionan en SSH (`dylan@172.17.0.2`). Ya dentro, `sudo` no está instalado (`sudo: command not found`), así que se enumeran binarios con bit **SUID** mediante `find / -perm -4000 2>/dev/null`. Aparece `/usr/bin/env` con SUID, un binario que normalmente no debería tenerlo. Siguiendo GTFOBins, `/usr/bin/env /bin/bash -p` lanza una shell que conserva los privilegios efectivos de root (`whoami` → `root`).

```mermaid
flowchart LR
    A["Despliegue<br/>172.17.0.2"] --> B["Nmap<br/>22/SSH · 80/HTTP · 3306/MySQL"]
    B --> C["curl -I<br/>Apache + PHPSESSID (PHP)"]
    B --> D["Gobuster<br/>index.php"]
    C --> E["Login web<br/>index.php (POST)"]
    D --> E
    E --> F["SQLi bypass<br/>' or 1=1-- -"]
    F --> G["Respuesta<br/>Dylan : KJSDFG789FGSDF78"]
    G --> H["SSH dylan<br/>5b7f0ec329ca"]
    H --> I["sudo -l<br/>sudo no instalado"]
    I --> J["find / -perm -4000<br/>/usr/bin/env con SUID"]
    J --> K["/usr/bin/env /bin/bash -p<br/>root"]
```

### Herramientas utilizadas

| Herramienta | Versión observada | Uso en la máquina |
| :--- | :---: | :--- |
| **Nmap** | 7.993 | Escaneo completo de puertos TCP, detección de versiones y scripts por defecto |
| **curl** | — | Consulta de cabeceras HTTP con `-I`; identificación de PHP y Apache |
| **Gobuster** | 3.8.2 | Fuerza bruta de directorios y archivos con `common.txt`; descubrimiento de `index.php` |
| **Navegador + DevTools (Inspector)** | — | Inspección del formulario, eliminación de `required` y cambio de `type` en el campo contraseña |
| **OpenSSH** | — | Acceso remoto como `dylan` |
| **find** | findutils | Enumeración de archivos con bit SUID: `find / -perm -4000 2>/dev/null` |
| **Bash** | 5.1 | Shell de `dylan` y shell de root con modo privilegiado `-p` |
| **GTFOBins** | — | Referencia para el abuso de `/usr/bin/env` con SUID |

> En esta resolución la inyección SQL se hizo **manualmente** en el navegador; no se utilizó `sqlmap`.

### Conceptos trabajados

- Metodología de pentesting por fases: reconocimiento, enumeración, explotación, post-explotación y escalada.
- Escaneo TCP SYN, plantilla de tiempos `-T 4`, detección de versiones (`-sV`) y scripts NSE (`-sC`).
- Interpretación de cabeceras HTTP, sesiones PHP (`PHPSESSID`) y del método `HEAD` con `curl -I`.
- Enumeración de contenido web y códigos de estado `200`, `403` y `404`.
- Formularios HTML, método `POST` y validación **client-side** (`required`) frente a la validación **server-side**.
- Inyección SQL en un login: bypass de autenticación con `' or 1=1-- -`, comentarios SQL y concatenación insegura de la consulta.
- Almacenamiento y exposición de contraseñas en texto plano; reutilización de credenciales entre la aplicación web y SSH.
- Enumeración local: `sudo -l`, ausencia de `sudo`, búsqueda de bits **SUID** con `find`.
- Diferencia entre SUID legítimo y SUID mal configurado; abuso de `/usr/bin/env` según GTFOBins.
- Modo privilegiado de Bash (`bash -p`) y conservación del UID efectivo (`euid`).

---

## 1. Despliegue de la máquina

La máquina se despliega con el script oficial de DockerLabs:

```bash
sudo bash auto_deploy.sh injection.tar
```

El script asigna la IP `172.17.0.2`, visible en las capturas de Nmap, curl y en el prompt de trabajo. Es una IP privada del rango por defecto de Docker en el equipo local; solo es accesible desde la red del laboratorio.

> **Nota:** la máquina es un contenedor Docker, no una máquina virtual completa. Esto se confirma en el prompt de SSH (`dylan@5b7f0ec329ca:~$`, con un ID de contenedor como hostname) y en el kernel mostrado en el banner (`7.3.7+kali3-amd64`, que corresponde al host que ejecuta Docker).

---

## 2. Reconocimiento con Nmap

### 2.1 Escaneo completo de puertos TCP

Primero se realizó un escaneo de todos los puertos TCP con salida normal al archivo `tagert` (nombre usado en la sesión):

```bash
nmap -p- --open -T 4 -sS -Pn -n -vvv -oN tagert 172.17.0.2
```

Salida (`01-recon/nmap-tagert.txt`):

```text
# Nmap 7.993 scan initiated Wed Dec 30 10:03:35 2026 as: /usr/lib/nmap/nmap -p- --open -T 4 -sS -Pn -n -vvv -oN tagert 172.17.0.2
Nmap scan report for 172.17.0.2
Host is up, received arp-response (0.0000030s latency).
Scanned at 2026-12-30 10:03:35 EST for 0s
Not shown: 65532 closed tcp ports (reset)
PORT     STATE SERVICE REASON
22/tcp   open  ssh     syn-ack ttl 64
80/tcp   open  http    syn-ack ttl 64
3306/tcp open  mysql   syn-ack ttl 64
MAC Address: 42:42:15:64:96:BC (Unknown)

Read data files from: /usr/share/nmap
# Nmap done at Wed Dec 30 10:03:35 2026 -- 1 IP address (1 host up) scanned in 0.91 seconds
```

![Nmap: escaneo completo de puertos TCP](05-evidence/01-nmap-tagert.png)

**Lectura de los parámetros:**

| Opción | Significado |
| :--- | :--- |
| `-p-` | Escanea los 65 535 puertos TCP |
| `--open` | Muestra solo los puertos abiertos |
| `-T 4` | Plantilla de tiempos «agresiva»: más rápida que `-T 3`, adecuada en una red local fiable |
| `-sS` | TCP SYN scan («half-open»); requiere privilegios de root |
| `-Pn` | Omite el descubrimiento de hosts y asume que el objetivo está activo |
| `-n` | No resuelve DNS inverso |
| `-vvv` | Salida muy detallada |
| `-oN tagert` | Guarda la salida en formato normal y legible en el archivo `tagert` |

Resultado: **tres puertos abiertos**, `22/tcp` (SSH), `80/tcp` (HTTP) y `3306/tcp` (MySQL). `65532 closed` + 3 abiertos = 65 535 puertos TCP.

> **Nota didáctica:** `-T 4` acelera el escaneo, pero en redes reales puede provocar pérdida de paquetes o alertas de IDS. En un entorno profesional conviene empezar con valores más conservadores y ajustar según la latencia y la sensibilidad del objetivo.

### 2.2 Detección de versiones y scripts por defecto

Sobre los tres puertos abiertos se ejecutó un escaneo con detección de versiones y scripts NSE por defecto, con salida grepable al archivo `object`:

```bash
nmap -sCV -p22,80,3306 -oG object 172.17.0.2
```

Salida (`01-recon/nmap-object.txt`):

```text
# Nmap 7.993 scan initiated Wed Dec 30 10:05:20 2026 as: /usr/lib/nmap/nmap -sCV -p22,80,3306 -oG object 172.17.0.2
Host: 172.17.0.2 (172.17.0.2)	Status: Up
Host: 172.17.0.2 (172.17.0.2)	Ports: 22/open/tcp//ssh//OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)/, 80/open/tcp//http//Apache httpd 2.4.52 ((Ubuntu))/, 3306/open/tcp//mysql//MariaDB 10.3.23 or earlier (unauthorized)/
# Nmap done at Wed Dec 30 10:05:28 2026 -- 1 IP address (1 host up) scanned in 7.76 seconds
```

![Nmap: detección de versiones y scripts por defecto](05-evidence/02-nmap-object.png)

| Puerto | Estado | Servicio Nmap | Versión detectada |
| :---: | :---: | :--- | :--- |
| `22/tcp` | open | SSH | OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0) |
| `80/tcp` | open | HTTP | Apache httpd 2.4.52 (Ubuntu) |
| `3306/tcp` | open | MySQL | MariaDB 10.3.23 or earlier (unauthorized) |

**Análisis:**

- **SSH (22):** probable vía de acceso si se consiguen credenciales. La versión de OpenSSH no muestra una debilidad trivial explotable.
- **HTTP (80):** Apache con aplicación web; es la superficie más probable para el acceso inicial.
- **MySQL (3306):** el servicio de Nmap se llama `mysql`, pero el banner corresponde a **MariaDB 10.3.23 o anterior**, un fork compatible con MySQL. La versión es antigua y está fuera de soporte; se investigó, pero **no se explotó este servicio** en la resolución. La vía efectiva fue la inyección SQL en el login web.

> **Concepto — `-sCV`:** `-sC` ejecuta los scripts NSE por defecto (banners, título HTTP, información de servicios) y `-sV` realiza sondas de detección de versión. Juntos aportan contexto suficiente para decidir qué servicio investigar primero.

### 2.3 Cabeceras HTTP con `curl -I`

Para confirmar la tecnología del servidor web se consultaron las cabeceras con una petición `HEAD`:

```bash
curl -I http://172.17.0.2
```

Salida (`01-recon/curl-headers.txt`):

```text
HTTP/1.1 200 OK
Date: Wed, 30 Dec 2026 19:32:47 GMT
Server: Apache/2.4.52 (Ubuntu)
Set-Cookie: PHPSESSID=0qc0ne9rt58o2464jr0jt97tf6; path=/
Expires: Thu, 19 Nov 1981 08:52:00 GMT
Cache-Control: no-store, no-cache, must-revalidate
Pragma: no-cache
Content-Type: text/html; charset=UTF-8
```

![Cabeceras HTTP con curl -I](05-evidence/03-curl-cabeceras.png)

**Hallazgos:**

- `Server: Apache/2.4.52 (Ubuntu)` confirma el servidor y el sistema.
- `Set-Cookie: PHPSESSID=...; path=/` indica una sesión gestionada por **PHP** (el nombre `PHPSESSID` es el identificador de sesión por defecto de PHP).
- `Expires: Thu, 19 Nov 1981 08:52:00 GMT` es el valor clásico que PHP envía para evitar que el navegador almacene en caché la cookie de sesión.
- `Cache-Control: no-store, no-cache, must-revalidate` y `Pragma: no-cache` refuerzan que no se cacheen respuestas dinámicas.
- `Content-Type: text/html; charset=UTF-8` indica una página HTML.

`curl -I` envía una petición `HEAD`, que devuelve las cabeceras sin el cuerpo. Es una forma rápida de obtener tecnología, cookies y cabeceras de seguridad sin descargar la página completa.

---

## 3. Enumeración web

### 3.1 Panel de login

Al visitar `http://172.17.0.2` se muestra un panel de inicio de sesión sencillo con dos campos, **User** y **Password**, y un botón **Login**. Al inspeccionar el formulario con las DevTools se ve que envía los datos por `POST` a `/index.php`.

![Panel de login con el payload SQLi en el campo User](05-evidence/05-login-payload-sqli.png)

El nombre de la máquina («Injection») y la presencia de un login con parámetros de entrada apuntan directamente a una posible **inyección SQL**.

### 3.2 Enumeración de directorios con Gobuster

Antes de atacar el login se enumeró contenido web con Gobuster y el diccionario `common.txt` de `dirb`:

```bash
gobuster dir -u http://172.17.0.2 -w /usr/share/wordlists/dirb/common.txt
```

Salida (`02-enumeration/gobuster-scan_file.txt`):

```text
===============================================================
Gobuster v3.8.2
by OJ Reeves (@TheColonial) & Christian Mehlmauer (@firefart)
===============================================================
[+] Url:                     http://172.17.0.2
[+] Method:                  GET
[+] Threads:                 10
[+] Wordlist:                /usr/share/wordlists/dirb/common.txt
[+] Negative Status codes:   404
[+] User Agent:              gobuster/3.8.2
[+] Timeout:                 10s
===============================================================
Starting gobuster in directory enumeration mode
===============================================================
.hta                 (Status: 403) [Size: 275]
.htpasswd            (Status: 403) [Size: 275]
.htaccess            (Status: 403) [Size: 275]
index.php            (Status: 200) [Size: 2921]
server-status        (Status: 403) [Size: 275]
===============================================================
Finished
===============================================================
```

![Enumeración de directorios con Gobuster](05-evidence/04-gobuster.png)

| Recurso | Código | Tamaño | Interpretación |
| :--- | :---: | :---: | :--- |
| `.hta`, `.htpasswd`, `.htaccess` | 403 | 275 B | Rutas protegidas por Apache; existen, pero no se puede acceder a su contenido |
| **`index.php`** | **200** | **2921 B** | Página de login; única ruta accesible descubierta |
| `server-status` | 403 | 275 B | Estado de Apache protegido; no accesible |

**Conclusiones:**

- El único recurso con código `200` es `index.php`, que ya se había visto en el navegador.
- Los `403` no son `404`: el servidor reconoce la ruta pero deniega el acceso. No aportan credenciales ni código fuente.
- `gobuster` no reveló rutas adicionales como `/admin`, `/config.php` o `/backup`; con este diccionario, la enumeración de contenido no da más superficie que el propio login.
- El siguiente paso lógico es probar la **inyección SQL** sobre el formulario de acceso, que es el único punto de entrada de la aplicación.

> **Concepto — códigos de estado:** `200 OK` indica éxito; `403 Forbidden` indica que el recurso existe (o la regla lo oculta) pero el servidor rechaza el acceso; `404 Not Found` indica que no se encontró. Distinguir `403` de `404` evita confundir una ruta protegida con una ruta inexistente.

---

## 4. Explotación web: inyección SQL y bypass de autenticación

### 4.1 El payload

En el campo **User** se introdujo:

```text
' or 1=1-- -
```

El campo **Password** se dejó vacío. La sintaxis `' or 1=1-- -` se lee así:

| Parte | Función |
| :--- | :--- |
| `'` | Cierra la cadena donde el servidor inserta el usuario |
| `or 1=1` | Añade una condición que siempre es verdadera |
| `-- ` | Inicia un comentario SQL en MySQL/MariaDB; todo lo que sigue se ignora |
| `-` | Forma parte del comentario; el espacio posterior a `--` es obligatorio en MySQL/MariaDB |

### 4.2 Por qué funciona

Suponiendo que la aplicación construye la consulta concatenando las entradas del usuario, el código vulnerable sería parecido a esto:

```sql
SELECT * FROM users WHERE user = '$user' AND password = '$password';
```

Al sustituir `$user` por `' or 1=1-- -` y dejar `$password` vacío, la consulta resultante equivale a:

```sql
SELECT * FROM users WHERE user = '' or 1=1-- -' AND password = '';
```

Como `1=1` siempre es verdadero, la condición se cumple para todas las filas y el motor devuelve el primer usuario de la tabla. Además, `-- ` comenta el resto (`-' AND password = ''`), por lo que **la contraseña nunca se comprueba**.

![Resultado del bypass: credenciales de Dylan expuestas en la respuesta](05-evidence/08-login-exitoso-credenciales.png)

Respuesta del servidor:

```text
Bienvenido Dylan! Has insertado correctamente tu contraseña: KJSDFG789FGSDF78
```

**Qué nos dice esta respuesta:**

- El usuario existe y se llama **Dylan** (el login usa `dylan` en minúsculas para SSH).
- La contraseña se almacena y se devuelve en **texto plano**: `KJSDFG789FGSDF78`.
- El mensaje confirma que el login se ha superado sin conocer la contraseña real; la aplicación no solo permite el acceso, sino que además filtra la contraseña del usuario en la respuesta.
- Las credenciales de la aplicación web parecen ser también las del sistema: se prueban por SSH y funcionan.

> **Concepto — inyección SQL (SQLi):** ocurre cuando datos controlados por el usuario se interpretan como código SQL porque la aplicación los concatena en la consulta sin separar datos de instrucciones. Es una de las vulnerabilidades más críticas (OWASP Top 10, categoría *Injection*; CWE-89). La mitigación principal es usar **consultas parametrizadas / prepared statements**, que envían la estructura SQL y los datos por canales separados.

### 4.3 Bypass de la validación client-side con DevTools

El formulario original tenía el campo contraseña marcado como obligatorio:

```html
<form action="/index.php" method="post">
    ...
    <label for="password">Password:</label>
    <input id="password" type="password" name="password" required>
    ...
</form>
```

![Inspector: el campo password tiene required](05-evidence/06-devtools-password-required.png)

Con `required`, el navegador aplica validación HTML5 e impide enviar el formulario si el campo está vacío. Como el payload SQLi comenta la comprobación de la contraseña, no hace falta escribir nada en ese campo, pero el navegador bloqueaba el envío.

Desde el **Inspector de DevTools** se modificó el DOM:

1. Se eliminó el atributo `required` para permitir el envío con la contraseña vacía.
2. Se cambió `type="password"` por `type="text"` para ver el contenido que se escribe (cambio meramente visual).

HTML modificado en el navegador:

```html
<input id="password" type="text" name="password">
```

![Inspector: input modificado a type="text" sin required](05-evidence/07-devtools-input-modificado.png)

**Lecciones de este paso:**

- La validación `required` es **client-side**: solo existe en el navegador y el usuario puede modificarla con DevTools o simplemente no usarla (por ejemplo, con `curl` o Burp Suite). **Nunca es un control de seguridad**; el servidor debe validar todo.
- Cambiar `type="password"` a `type="text"` solo afecta a cómo se muestra el texto en pantalla; no cambia el valor enviado ni el resultado de la inyección. El cambio relevante fue quitar `required`, y aun así el bypass real ocurre en el **servidor** por la SQLi.
- Si el servidor validara correctamente la contraseña y usara consultas parametrizadas, quitar `required` no habría servido de nada: el envío con contraseña vacía habría fallado igualmente.

---

## 5. Acceso SSH con las credenciales obtenidas

Con el usuario `dylan` y la contraseña `KJSDFG789FGSDF78` se accedió por SSH:

```bash
ssh dylan@172.17.0.2 -p 22
```

Salida:

```text
dylan@172.17.0.2's password:
Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 7.3.7+kali3-amd64 x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/pro

This system has been minimized by removing packages and content that are
not required on a system that users do not log into.

To restore this content, you can run the 'unminimize' command.
Last login: Wed Dec 30 19:51:19 2026 from 172.17.0.1
dylan@5b7f0ec329ca:~$
```

![Acceso SSH como dylan](05-evidence/09-ssh-dylan.png)

**Observaciones:**

- El acceso inicial es como usuario sin privilegios (`dylan`), no como root.
- El banner muestra Ubuntu 22.04.4 LTS y el kernel `7.3.7+kali3-amd64` del host que ejecuta el contenedor.
- El hostname `5b7f0ec329ca` es otro identificador típico de contenedor Docker, coherente con DockerLabs.
- Las credenciales de la aplicación web fueron reutilizadas en el sistema operativo. Es una mala práctica de seguridad: un fallo en la aplicación web se convierte en acceso directo a la máquina.

---

## 6. Post-explotación y enumeración local

### 6.1 `sudo -l`: sudo no está instalado

Lo primero en la enumeración local fue comprobar si el usuario podía usar `sudo`:

```bash
sudo -l
```

Resultado (`04-privesc/sudo-l.txt`):

```text
-bash: sudo: command not found
```

![sudo -l falla y búsqueda de binarios SUID](05-evidence/10-sudo-l-find-suid.png)

**Interpretación:** no es un error de permisos ni una contraseña incorrecta; el binario `sudo` no está instalado en el contenedor. Por tanto, no hay reglas de `sudoers` que revisar. El siguiente paso es enumerar los binarios con bit **SUID**, que también pueden permitir ejecutar código con privilegios de root.

### 6.2 Enumeración de binarios SUID con `find`

Se buscó en todo el sistema de archivos archivos con bit SUID, descartando los errores de permisos:

```bash
find / -perm -4000 2>/dev/null
```

Salida (`04-privesc/find-suid.txt`):

```text
/usr/bin/passwd
/usr/bin/env
/usr/bin/umount
/usr/bin/newgrp
/usr/bin/su
/usr/bin/chsh
/usr/bin/mount
/usr/bin/gpasswd
/usr/bin/chfn
/usr/lib/openssh/ssh-keysign
/usr/lib/dbus-1.0/dbus-daemon-launch-helper
```

**Desglose del comando:**

| Parte | Significado |
| :--- | :--- |
| `find /` | Busca desde el directorio raíz en todo el sistema |
| `-perm -4000` | Coincide con archivos que tienen el bit SUID activado (`-` significa «todos estos bits deben estar presentes») |
| `2>/dev/null` | Redirige la salida de errores (`stderr`) a `/dev/null` para no ver los «Permission denied» de directorios inaccesibles |

**¿Qué es el bit SUID?**

En Linux, cuando un archivo ejecutable tiene el bit **SUID** (*Set User ID*) y el usuario lo ejecuta, el proceso resultante se ejecuta con el **UID efectivo del dueño del archivo**, no con el del usuario que lo invocó. Si el dueño es `root`, el programa corre como `root` aunque lo lance `dylan`. Es el mecanismo que usan binarios como `passwd` o `su` para funcionar. En `ls -l` se representa con una `s` en el permiso de ejecución del propietario: `-rwsr-xr-x`.

**Análisis de los resultados:**

- `passwd`, `chsh`, `chfn`, `gpasswd`, `su`, `newgrp`, `mount`, `umount`, `ssh-keysign` y `dbus-daemon-launch-helper` son binarios que habitualmente pueden tener SUID por diseño.
- **`/usr/bin/env`** no es un binario al que se le asigne SUID normalmente. Su presencia en la lista es anómala y un candidato claro a escalada de privilegios.
- Para confirmar propietario y permisos se puede usar `ls -l /usr/bin/env`; si aparece `-rwsr-xr-x root root`, el binario se ejecuta como root.

> **Concepto — enumeración SUID:** tras obtener acceso a un usuario, revisar `sudo -l`, archivos SUID (`find / -perm -4000 -type f 2>/dev/null`), capabilities (`getcap -r / 2>/dev/null`), tareas cron y servicios es parte estándar de la escalada local. Los binarios encontrados se contrastan con GTFOBins para ver si permiten ejecutar comandos o leer archivos como root.

---

## 7. Escalada de privilegios a root

### 7.1 Abuso de `/usr/bin/env` (GTFOBins)

`env` es una utilidad que ejecuta otro programa con un entorno modificado. Si `/usr/bin/env` tiene SUID y pertenece a root, el programa que ejecute heredará el UID efectivo de root. GTFOBins documenta este abuso para `env` en su variante SUID.

Se ejecutó:

```bash
/usr/bin/env /bin/bash -p
```

Resultado (`04-privesc/escalada-env.txt`):

```text
bash-5.1# whoami
root
bash-5.1#
```

![Escalada a root con /usr/bin/env /bin/bash -p](05-evidence/11-escalada-root-env.png)

### 7.2 Por qué funciona y por qué hace falta `-p`

- `/usr/bin/env` tiene SUID root: al ejecutarlo, el proceso arranca con **UID efectivo 0**.
- `env` interpreta `/bin/bash` como el comando a ejecutar y lo lanza heredando ese UID efectivo.
- **`-p` (privileged mode) es clave en Bash.** Cuando Bash se inicia con UID real distinto del UID efectivo (por ejemplo, real `dylan`, efectivo `root`), por seguridad **descarta los privilegios** y vuelve al UID real. Con `-p`, Bash no hace ese descarte y conserva el UID efectivo 0. Por eso sin `-p` se obtiene una shell normal de `dylan`, y con `-p` se obtiene una shell de root.
- El prompt `bash-5.1#` no muestra el nombre de usuario, pero `whoami` confirma `root`.
- Alternativas equivalentes documentadas en GTFOBins son `/usr/bin/env /bin/sh -p` o `./env /bin/sh -p`.

Con esto se completa la escalada: `dylan` → `root` en la máquina **Injection**.

---

## 8. Caminos descartados y decisiones

| Camino | Resultado | Decisión |
| :--- | :--- | :--- |
| **Gobuster** con `common.txt` | Solo `index.php` con `200`; `.hta`, `.htpasswd`, `.htaccess` y `server-status` con `403` | No había más rutas que enumerar; el foco pasa al login |
| **Investigación de MariaDB 10.3.23 en el puerto 3306** | Versión antigua y fuera de soporte; se buscó información sobre vulnerabilidades, pero no se encontró ni ejecutó un exploit para ese servicio | Se descarta como vía principal y se aprovecha la superficie web; el puerto 3306 queda documentado como hallazgo de exposición |
| **`sudo -l`** | `sudo: command not found` | No hay `sudo` instalado; se pivota a la enumeración de binarios SUID |
| **`find / -perm -4000 2>/dev/null`** | Lista de binarios SUID; destaca `/usr/bin/env` | Se consulta GTFOBins y se explota `env` para obtener root |

Documentar los caminos descartados también forma parte de un pentesting ordenado: evita repetir trabajo, justifica las decisiones y deja constancia de que la ausencia de resultados en una vía no detuvo la enumeración.

---

## 9. Vulnerabilidades y remediación

| # | Vulnerabilidad | Evidencia | Impacto | CWE | Remediación |
| :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **Inyección SQL en el login (`index.php`)** | Payload `' or 1=1-- -` en el campo usuario permite iniciar sesión sin contraseña | Bypass de autenticación, acceso no autorizado y lectura de datos de la base de datos | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | Usar consultas parametrizadas / prepared statements con parámetros enlazados; nunca concatenar entradas en SQL; validar con lista blanca cuando aplique; usuario de base de datos con mínimos privilegios; mensajes de error genéricos; WAF como defensa en profundidad; pruebas de seguridad periódicas |
| 2 | **Validación de formulario solo en el cliente (`required`)** | Se elimina `required` desde DevTools y el formulario se envía con contraseña vacía | El navegador no es un control de seguridad; facilita el bypass y demuestra ausencia de validación server-side equivalente | [CWE-602](https://cwe.mitre.org/data/definitions/602.html) | Validar todos los campos en el servidor; usar `required` solo como ayuda de usabilidad; no confiar en el DOM ni en JavaScript del cliente |
| 3 | **Contraseña en texto plano y expuesta en la respuesta** | La web responde: «Bienvenido Dylan! Has insertado correctamente tu contraseña: KJSDFG789FGSDF78» | Cualquier bypass o error de lógica revela la contraseña; si se reutiliza, compromete otros servicios | [CWE-256](https://cwe.mitre.org/data/definitions/256.html), [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Almacenar solo hashes robustos con sal (Argon2id, bcrypt o scrypt); nunca devolver la contraseña ni datos sensibles en respuestas; mensajes de login genéricos |
| 4 | **Reutilización de credenciales entre la aplicación web y SSH** | `dylan:KJSDFG789FGSDF78` funciona en el login web y en `ssh dylan@172.17.0.2` | Un fallo web se convierte en acceso directo al sistema operativo | [CWE-522](https://cwe.mitre.org/data/definitions/522.html) | Credenciales distintas por servicio; MFA; deshabilitar autenticación SSH por contraseña y usar solo claves; rotación de secretos; mínimo privilegio para la cuenta `dylan` |
| 5 | **MariaDB/MySQL expuesto en el puerto 3306 con versión antigua** | Nmap detecta `3306/tcp open mysql` con `MariaDB 10.3.23 or earlier` | Aumenta la superficie de ataque; una versión fuera de soporte puede tener vulnerabilidades conocidas | [CWE-668](https://cwe.mitre.org/data/definitions/668.html), [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html) | No publicar el puerto 3306; enlazar solo a `127.0.0.1` o a una red interna y filtrar con firewall; actualizar a una versión soportada; autenticación fuerte y usuario de aplicación con privilegios mínimos |
| 6 | **Bit SUID mal configurado en `/usr/bin/env`** | Aparece en `find / -perm -4000 2>/dev/null`; `/usr/bin/env /bin/bash -p` da `root` | Escalada de privilegios local de `dylan` a `root` | [CWE-269](https://cwe.mitre.org/data/definitions/269.html), [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | Retirar el bit SUID (`chmod u-s /usr/bin/env`); auditar periódicamente los SUID con `find / -perm -4000 -type f`; comparar con una línea base; usar verificación de paquetes e integridad de archivos; revisar GTFOBins y aplicar mínimo privilegio |
| 7 | **Ausencia de controles adicionales en SSH (autenticación por contraseña)** | El acceso SSH se realiza con la contraseña obtenida de la web | Facilita el acceso con credenciales filtradas o débiles | [CWE-307](https://cwe.mitre.org/data/definitions/307.html) | Deshabilitar `PasswordAuthentication`, usar solo claves SSH, limitar usuarios con `AllowUsers`, aplicar `fail2ban` o rate limiting y MFA donde aplique |

> **Nota sobre las evidencias:** las credenciales mostradas (`dylan:KJSDFG789FGSDF78`) pertenecen exclusivamente a este laboratorio público de DockerLabs. En un informe profesional real se redactarían o marcarían como confidenciales.

---

## 10. Lecciones aprendidas

1. **El reconocimiento completo revela servicios que no siempre son la vía.** El puerto 3306 (MariaDB) estaba expuesto y su versión era antigua, pero el camino efectivo fue la aplicación web. Documentar el servicio y su versión sigue siendo valioso para la fase de remediación.
2. **Las cabeceras HTTP dan contexto rápido.** `curl -I` identificó Apache y una sesión PHP (`PHPSESSID`) en una sola petición, orientando el análisis hacia una aplicación PHP.
3. **La enumeración negativa también dirige el ataque.** Gobuster solo encontró `index.php` y rutas `403`; al descartar rutas ocultas, el único punto de entrada lógico era el propio formulario de login.
4. **El nombre de la máquina es una pista.** «Injection» sugería SQLi, y el login con campos de texto era el lugar adecuado para probarla.
5. **La inyección SQL se puede entender y explotar a mano.** `' or 1=1-- -` convierte la condición en verdadera y comenta la comprobación de la contraseña. Comprender la consulta resultante vale más que lanzar una herramienta sin entender qué hace.
6. **La validación del cliente no es seguridad.** Quitar `required` con DevTools permitió enviar la contraseña vacía; el servidor siguió procesando la inyección. Cambiar `type="password"` a `type="text"` solo es cosmético.
7. **Una respuesta puede filtrar más de lo que parece.** El mensaje de bienvenida devolvió la contraseña en texto plano del usuario Dylan. Esa credencial sirvió directamente para SSH, lo que muestra el peligro de almacenar y reutilizar contraseñas.
8. **`sudo` no es la única vía de escalada.** Al no existir `sudo`, la enumeración de SUID con `find / -perm -4000 2>/dev/null` encontró `/usr/bin/env`, un binario que normalmente no debería ser SUID.
9. **`bash -p` es imprescindible en este abuso de SUID.** Bash descarta privilegios cuando el UID real y el efectivo difieren; el modo privilegiado `-p` evita ese descarte y conserva el `euid 0` que hereda de `env`.
10. **GTFOBins y las líneas base de SUID son aliados.** Conocer qué binarios suelen tener SUID (passwd, su, mount, etc.) permite detectar anomalías como `env`; GTFOBins indica cómo abusar de ellos para verificar el riesgo y luego eliminarlo.
11. **Documentar evidencia y comandos desde el inicio.** Guardar las salidas de Nmap (`tagert`, `object`), cabeceras (`curl`), Gobuster, `find` y la escalada permitió reconstruir toda la cadena y redactar este writeup.

---

## 11. Referencias

- **DockerLabs** — plataforma oficial: <https://dockerlabs.es>
- **Autoría de DockerLabs** (Mario Álvarez Fernández, «El Pingüino de Mario»): <https://dockerlabs.es/autoria>
- **Descarga de Injection**: <https://dockerlabs.es/maquinas/5/descargar>
- **Nmap Reference Guide**: <https://nmap.org/book/man.html>
- **Gobuster**: <https://github.com/OJ/gobuster>
- **OWASP — SQL Injection Prevention Cheat Sheet**: <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html>
- **OWASP Top 10 — A03:2021 Injection**: <https://owasp.org/Top10/A03_2021-Injection/>
- **GTFOBins — env**: <https://gtfobins.github.io/gtfobins/env/>
- **Bash Reference Manual — Privileged Mode**: <https://www.gnu.org/software/bash/manual/html_node/The-Set-Builtin.html>
- **MITRE CWE**: <https://cwe.mitre.org/>

---

## 12. Evidencias de la sesión

Todas las capturas están en [`05-evidence/`](05-evidence/) y se referencian a lo largo del writeup.

| # | Captura | Fase | Qué muestra |
| :---: | :--- | :--- | :--- |
| 01 | [`01-nmap-tagert.png`](05-evidence/01-nmap-tagert.png) | Reconocimiento | Nmap `-p- --open -T 4 -sS -Pn -n -vvv`: puertos 22, 80 y 3306 abiertos |
| 02 | [`02-nmap-object.png`](05-evidence/02-nmap-object.png) | Reconocimiento | Nmap `-sCV`: OpenSSH 8.9p1, Apache 2.4.52 y MariaDB 10.3.23 o anterior |
| 03 | [`03-curl-cabeceras.png`](05-evidence/03-curl-cabeceras.png) | Reconocimiento | Cabeceras HTTP: Apache/2.4.52, `PHPSESSID` (PHP), cookies y caché |
| 04 | [`04-gobuster.png`](05-evidence/04-gobuster.png) | Enumeración web | Gobuster: `index.php` con 200; `.hta`, `.htpasswd`, `.htaccess` y `server-status` con 403 |
| 05 | [`05-login-payload-sqli.png`](05-evidence/05-login-payload-sqli.png) | Explotación web | Formulario de login con `' or 1=1-- -` en User y Password vacío |
| 06 | [`06-devtools-password-required.png`](05-evidence/06-devtools-password-required.png) | Explotación web | Inspector: `form action="/index.php" method="post"` e input `password` con `required` |
| 07 | [`07-devtools-input-modificado.png`](05-evidence/07-devtools-input-modificado.png) | Explotación web | Input modificado en el DOM a `type="text"` sin `required` |
| 08 | [`08-login-exitoso-credenciales.png`](05-evidence/08-login-exitoso-credenciales.png) | Explotación web | Login exitoso: «Bienvenido Dylan! Has insertado correctamente tu contraseña: KJSDFG789FGSDF78» |
| 09 | [`09-ssh-dylan.png`](05-evidence/09-ssh-dylan.png) | Acceso inicial | Sesión SSH como `dylan` en el contenedor `5b7f0ec329ca` (Ubuntu 22.04.4 LTS) |
| 10 | [`10-sudo-l-find-suid.png`](05-evidence/10-sudo-l-find-suid.png) | Post-explotación | `sudo: command not found` y `find / -perm -4000 2>/dev/null` con `/usr/bin/env` entre los SUID |
| 11 | [`11-escalada-root-env.png`](05-evidence/11-escalada-root-env.png) | Escalada de privilegios | `/usr/bin/env /bin/bash -p` y `whoami` → `root` |
