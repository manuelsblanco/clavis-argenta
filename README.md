# Clavis Argenta

CLI local para revisar activos propios con herramientas habituales de Kali Linux. La primera versión cubre tres tipos de objetivo: aplicaciones web, servidores y repositorios de código.

## Inicio

Requiere Python 3.10 o posterior. La CLI no necesita paquetes de Python adicionales; los escáneres se instalan por separado.

Para instalar en Kali Linux o Ubuntu:

```bash
git clone https://github.com/manuelsblanco/clavis-argenta.git
cd clavis-argenta
./install.sh
clavis
```

El instalador enlaza `clavis` desde `~/.local/bin` e instala Nmap, Trivy, ZAP, pipx, Podman, Semgrep y la imagen oficial de ZAP Baseline. Necesita conexión y solicitará la contraseña de `sudo`. En Ubuntu, Trivy procede de su repositorio oficial y ZAP se instala con Snap si aún no está presente. Si `~/.local/bin` no está en `PATH`, añádelo a tu configuración de shell. También puedes ver el plan de instalación con `clavis install` y ejecutarlo más tarde con `clavis install --execute`.

Al escribir `clavis` en una terminal interactiva aparece un menú para elegir web, servidor o repositorio de código. También puedes usar `clavis doctor` y `clavis plan` desde cualquier directorio. Para ejecutar sin instalar dependencias, usa Python directamente:

```bash
cd clavis-argenta
python3 clavis_argenta.py init
python3 clavis_argenta.py doctor
python3 clavis_argenta.py plan
```

`init` crea `targets.json` con listas vacías. Añade solamente activos que administras o para los que tienes autorización explícita. Ejemplo:

```json
{
  "web": ["https://app.example.test"],
  "servers": ["192.0.2.10"],
  "repos": ["/ruta/absoluta/mi-proyecto"]
}
```

`plan` enseña las comprobaciones previstas y las herramientas ausentes. `run` sin opciones también muestra el plan. Para iniciar las comprobaciones:

```bash
python3 clavis_argenta.py run --execute
```

Los informes se guardan en `reports/<fecha>/` y contienen resúmenes HTML, JSON y Markdown, además de las salidas originales de cada herramienta. Abre `summary.html` en el navegador para revisar los resultados. Para regenerar un informe anterior: `clavis render reports/<fecha>`. `targets.json` y `reports/` quedan fuera de Git porque pueden contener información sensible.

## Comprobaciones

| Área | Herramienta | Comportamiento |
| --- | --- | --- |
| Web | Python estándar | Solicita solo la URL configurada, sin seguir redirecciones; revisa cabeceras y TLS. |
| Web | ZAP Baseline (imagen oficial en Podman) | Opcional: análisis pasivo y rastreo básico de la URL configurada. Desactivado por defecto; se habilita con `--zap`. |
| Servidor | Nmap | Sondeo TCP de los 20 puertos más comunes, a baja velocidad, sin scripts NSE. |
| Código | Semgrep | Reglas automáticas sobre el repositorio local, sin enviar tráfico al objetivo. |
| Dependencias | Trivy | Análisis de archivos y dependencias del repositorio local. |

Las observaciones de cabeceras son pistas de endurecimiento, no pruebas de una vulnerabilidad explotable. Las salidas de los escáneres requieren revisión. Esta versión no explota fallos ni cambia aplicaciones o servidores automáticamente: el informe propone el siguiente paso de corrección y permite repetir la revisión tras aplicar un arreglo.

Si una herramienta no está instalada, su comprobación queda marcada como omitida. `doctor` muestra la disponibilidad real. El análisis ZAP Baseline usa la imagen oficial en Podman; `zaproxy` instala además la aplicación de escritorio en Kali.
