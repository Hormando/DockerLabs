# DockerLabs — Writeups de pentesting

Colección de writeups de las máquinas de **[DockerLabs](https://dockerlabs.es)**, una plataforma de laboratorios vulnerables basados en Docker creada por **Mario Álvarez Fernández** («El Pingüino de Mario»).

Cada máquina está documentada con su reconocimiento, enumeración, explotación, post-explotación, escalada de privilegios, evidencias y una sección de **vulnerabilidades y remediación** orientada a auditoría defensiva.

> ⚠️ **Aviso:** todo el contenido pertenece a laboratorios deliberadamente vulnerables, desplegados en local y resueltos en un entorno autorizado. Las técnicas aquí descritas no deben utilizarse fuera de sistemas propios o con autorización expresa por escrito.

## Máquinas

| Máquina | Dificultad | SO | Categorías | Fecha | Writeup |
| :--- | :---: | :---: | :--- | :---: | :---: |
| **Legacybughunter** | Fácil | Linux (Ubuntu 22.04) | Enumeración web · Análisis de binarios · COBOL/GnuCOBOL · Fuerza bruta SSH · Escalada vía `sudo`/GTFOBins | 2026-12-29 | [Ver writeup](Legacybughunter/README.md) |
| **Injection** | Fácil | Linux (Ubuntu 22.04) | Inyección SQL · Bypass de autenticación · DevTools · Enumeración SUID · Escalada con `env`/GTFOBins | 2026-12-30 | [Ver writeup](Injection/README.md) |

## Estructura del repositorio

```text
DockerLabs/
├── README.md
├── .gitignore
├── Legacybughunter/
│   ├── README.md                 # Writeup completo
│   ├── 01-recon/                 # Nmap y salidas de reconocimiento
│   ├── 02-enumeration/           # Web, metadatos, Gobuster, strings
│   ├── 03-exploitation/          # Wordlist, Hydra y acceso inicial
│   ├── 04-privesc/               # Enumeración local, sudo y root
│   └── 05-evidence/              # Capturas de pantalla de la sesión
└── Injection/
    ├── README.md                 # Writeup completo
    ├── 01-recon/                 # Nmap y cabeceras HTTP
    ├── 02-enumeration/           # Gobuster y enumeración web
    ├── 03-exploitation/          # Payload SQLi, bypass con DevTools y notas
    ├── 04-privesc/               # sudo, find SUID y escalada con env
    └── 05-evidence/              # Capturas de pantalla de la sesión
```

Cada máquina sigue las mismas fases para facilitar la comparación y el estudio:

1. **Reconocimiento** — descubrimiento de puertos y servicios.
2. **Enumeración** — superficie web, archivos, metadatos y binarios.
3. **Explotación** — obtención del acceso inicial.
4. **Post-explotación y escalada** — enumeración local y privilegios de root.
5. **Evidencias y reporte** — capturas, hallazgos y remediación.

## Sobre DockerLabs

- Web oficial: <https://dockerlabs.es>
- Autoría y canales oficiales: <https://dockerlabs.es/autoria>
- Creador: **Mario Álvarez Fernández**, conocido como **El Pingüino de Mario**.

## Autor

Writeups y documentación: **hormando06**.
