# Clavis Argenta

CLI local para revisar activos propios con herramientas habituales de Kali Linux: aplicaciones web, servidores, dominios, repositorios de código e imágenes de contenedor. Sigue una metodología de pentesting profesional (alcance autorizado, evidencias, verificación, repruebas y cobertura explícita), pero **no explota fallos ni modifica los sistemas**: solo observa y propone el siguiente paso.

## Inicio

Requiere Python 3.10 o posterior y no necesita paquetes de Python adicionales. Los escáneres se instalan por separado.

```bash
git clone https://github.com/manuelsblanco/clavis-argenta.git
cd clavis-argenta
./install.sh               # enlaza `clavis` en ~/.local/bin y pregunta si instalar las herramientas
./install.sh --with-deps   # igual, instalando las herramientas sin preguntar (usa sudo)
clavis
```

También se puede instalar como paquete (`pipx install .`). En ese caso los datos (`targets.json`, `triage.json`, `reports/`, `cache/`, `lab/`) se guardan en `~/.local/share/clavis-argenta`; con `CLAVIS_HOME=/ruta` se elige otra carpeta. Desde el repositorio clonado, se guardan junto al código. Sin instalar, funciona con `python3 clavis_argenta.py <orden>`.

Las herramientas externas son Nmap, Trivy, Semgrep, Gitleaks, `dig`, Podman y la imagen de ZAP Baseline. Se instalan con `clavis install --execute` (Kali o Ubuntu). Las versiones de ZAP, Semgrep y las imágenes del laboratorio están fijadas en `clavis/pins.json` (las imágenes, por digest).

## Alcance y autorización

`clavis init` crea `targets.json` con permisos `0600`. `--config <fichero>` permite usar otro.

```json
{
  "authorization": {"owner": "Equipo Plataforma", "reference": "SEC-1234", "expires": "2027-03-31"},
  "allowed_networks": ["192.0.2.0/24"],
  "never_touch": ["192.0.2.1", "pagos.example.test"],
  "profile": "quiet",
  "timeouts": {"zap": 1200},
  "tls_ca_file": "",
  "web_auth": {"https://app.example.test": {"header": "Authorization", "env": "APP_TOKEN"}},
  "web": ["https://app.example.test"],
  "servers": ["192.0.2.10"],
  "repos": ["/ruta/absoluta/mi-proyecto"],
  "domains": ["example.test"],
  "images": ["registry.example.test/app:1.4.2"]
}
```

Antes de ejecutar nada, Clavis aplica estas comprobaciones:

- **Autorización**: `run --execute` y `retest --execute` se niegan si falta el responsable, la referencia del permiso o la caducidad, o si la autorización ha caducado.
- **Resolución contra el alcance**: cada host web y cada servidor se resuelve por DNS, y todas sus IPs deben estar dentro de `allowed_networks`. Si un objetivo queda fuera, no se ejecuta nada. Nmap recibe la IP validada, no el nombre, para que un cambio de DNS posterior no saque el análisis del alcance.
- **`never_touch`**: IPs, rangos CIDR o dominios (incluidos sus subdominios) que nunca se analizan.
- **Perfiles de ruido**: `quiet` (top-20 puertos TCP a 2 paquetes/s y 1 minuto de ZAP) o `balanced` (top-100 a 10 paquetes/s, detección ligera de versiones y 3 minutos de ZAP).

Otros campos:

- **`web_auth`**: ZAP analiza también la parte autenticada. El valor de la cabecera **no se escribe en el fichero**: se lee de la variable de entorno indicada (`export APP_TOKEN="Bearer …"`) y se pasa al contenedor por nombre, así que no aparece en órdenes, auditoría ni informes.
- **`tls_ca_file`**: ruta absoluta a una CA propia (entornos internos o el laboratorio) para validar certificados.
- **`domains`**: comprobaciones de DNS (SPF, DMARC, CAA, DNSSEC). Solo hacen consultas DNS normales.
- **`images`**: imágenes de contenedor que Trivy analiza (vulnerabilidades del sistema base y de las librerías).

## Flujo de trabajo

```bash
clavis plan [--zap]                      # alcance resuelto, comprobaciones y estado de la autorización
clavis run --execute [--zap] [--fail-on high] [--offline]
clavis findings reports/<fecha>          # hallazgos con su id y prioridad
clavis triage <id> --status verified --reason "curl -I muestra la cabecera ausente"
clavis retest reports/<fecha> <id> --execute   # repite solo la comprobación que lo produjo
clavis diff reports/<antes> reports/<después>  # nuevos / corregidos / persistentes / sin reprobar
clavis render reports/<fecha>            # regenera el informe (también actualiza informes antiguos)
clavis export reports/<fecha>            # CSV para hoja de cálculo, Jira o DefectDojo
clavis history                           # evolución entre análisis y tiempo medio hasta corregir
clavis discover example.test --execute   # propone subdominios (no cambia el alcance)
clavis assist reports/<fecha>            # sugerencias de triaje con IA (simulación por defecto)
clavis doctor                            # herramientas, imagen ZAP y autorización
```

- **Identificadores estables**: el mismo problema en el mismo activo conserva su id entre ejecuciones. Con eso funcionan `diff`, `retest`, `history` y el triaje.
- **Triaje**: estados `unverified`, `verified`, `false_positive` y `accepted_risk`. Cualquier estado distinto de `unverified` exige una justificación. Las decisiones se guardan en `triage.json` y se aplican a todos los informes.
- **`diff`** solo marca un hallazgo como corregido si la comprobación que lo encontró terminó en el informe nuevo. ZAP no recorre siempre las mismas páginas, así que sus hallazgos desaparecidos aparecen como «probablemente corregidos»; `retest` los da por corregidos cuando una segunda reprueba tampoco los encuentra.
- **`--fail-on <severidad>`** devuelve el código 3 si hay hallazgos activos de esa severidad o mayor (sin contar duplicados, falsos positivos ni riesgos aceptados). Los errores devuelven 2.

### Priorización

Cada hallazgo recibe una prioridad de 0 a 100 con sus motivos: severidad, explotación activa conocida (catálogo [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)), probabilidad de explotación ([EPSS](https://www.first.org/epss/)), si alguien lo verificó, si dos herramientas lo confirman y si hay versión corregida. Para KEV y EPSS solo se envían identificadores CVE públicos; las respuestas se guardan 24 horas en `cache/`. Con `--offline` no se consulta nada.

Los problemas que varias herramientas encuentran a la vez (por ejemplo, la falta de CSP vista por la comprobación de cabeceras y por ZAP) se agrupan: uno queda como principal y el resto como duplicados, que no se cuentan dos veces.

### Triaje asistido por IA (opcional)

`clavis assist` propone, para los hallazgos pendientes más urgentes, si parecen reales, falsos positivos o necesitan revisión manual, y cómo confirmarlo. Es **opcional y explícito**:

- Sin `--execute` no envía nada: muestra exactamente el JSON que se enviaría.
- Antes de enviar, redacta los datos: hosts como `<asset-1>`, IPs, correos, tokens, valores de cookies y rutas absolutas. Los hallazgos de secretos no se envían nunca, ni las salidas originales de las herramientas.
- Las sugerencias se guardan en `reports/<fecha>/assist.json` y el informe las muestra como «Sugerencia de IA (no verificada)». **No cambian el estado de ningún hallazgo**: la decisión se toma con `clavis triage`.

Necesita el SDK oficial (`pipx inject clavis-argenta anthropic`, o `pip install anthropic`) y credenciales de la API de Claude:

```bash
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

El modelo por defecto es `claude-opus-5-6` (se cambia con `--model` o `CLAVIS_ASSIST_MODEL`). Ese modelo requiere retención de datos de 30 días; en organizaciones con retención cero usa `--model claude-opus-5-5`. Si tu organización exige un proveedor o una pasarela de IA aprobados, comprueba que este uso lo cumple antes de activar `--execute`.

## Informes

Cada ejecución crea `reports/<fecha>/` con permisos `0700` y estos archivos:

| Archivo | Contenido |
| --- | --- |
| `summary.html` | Informe autocontenido pensado para leerse sin conocer las herramientas: veredicto, «Qué hacer primero» (acciones agrupadas, por ejemplo «Actualizar jsonwebtoken 0.4.0 → 9.0.0 · resuelve 6 vulnerabilidades»), gráficos con vista de tabla, todos los problemas por área con filtros, qué no se ha revisado, cómo se hizo y glosario. Modo claro y oscuro. |
| `summary.md` | El mismo contenido en Markdown. |
| `summary.json` | Datos normalizados (formato 2). |
| `summary.sarif` | SARIF 2.1.0 para GitHub code scanning, DefectDojo u otras herramientas (`gh api` o la acción `github/codeql-action/upload-sarif`). |
| `audit.json` | Quién ejecutó, cuándo, huella SHA-256 del alcance, autorización, órdenes y códigos de salida. También se añade una línea a `reports/audit.log`. |
| `NN-<herramienta>-<objetivo>/` | Salidas originales de cada herramienta (incluido el SBOM CycloneDX, `sbom.cdx.json`). |

Cada hallazgo incluye severidad, confianza, CWE, evidencia, contraevidencia (motivos por los que podría no ser real), qué hacer y una orden para verificarlo a mano. Las salidas originales de Trivy y Gitleaks pueden contener fragmentos de secretos (Gitleaks se ejecuta con `--redact`); los resúmenes nunca los copian, ni copian autores o correos de los commits, y los valores de las cookies se redactan.

## Comprobaciones

| Área | Herramienta | Comportamiento |
| --- | --- | --- |
| Web | Python estándar | GET y HEAD a la raíz, sin seguir redirecciones. HSTS, CSP, `nosniff`, protección frente a marcos, Referrer-Policy, Permissions-Policy, versiones en `Server`/`X-Powered-By`, atributos de cookies y `/.well-known/security.txt`. |
| TLS | Python estándar | Validez del certificado, caducidad, emisor y versión negociada; prueba si aún acepta TLS 1.0/1.1. |
| TLS | Nmap `ssl-enum-ciphers` | Protocolos y suites de cifrado aceptados, con su nota. |
| Web | ZAP Baseline (imagen fijada, en Podman) | Opcional con `--zap`: rastreo pasivo sin ataques activos, autenticado si hay `web_auth`. |
| Servidor | Nmap | Conexión TCP a los puertos más comunes según el perfil. |
| DNS | `dig` | SPF, DMARC, CAA y DNSSEC de cada dominio. |
| Código | Semgrep | Reglas `p/owasp-top-ten` y `p/secrets` con `--metrics=off`. |
| Secretos | Gitleaks | Secretos en todo el historial de Git, con `--redact`. |
| Dependencias | Trivy | Vulnerabilidades, configuración incorrecta, secretos y licencias del repositorio, y SBOM. |
| Imágenes | Trivy | Vulnerabilidades de las imágenes de `images`. |

Si una herramienta no está instalada, su comprobación queda como omitida y figura en «Qué no se ha revisado». Los hallazgos sin verificar son indicios, no vulnerabilidades confirmadas.

## Laboratorio local

Para practicar o probar cambios sin tocar nada real, `clavis lab` levanta [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) (deliberadamente vulnerable) detrás de un proxy TLS con una CA propia de 7 días, publicado **solo en 127.0.0.1**:

```bash
clavis lab up --with-source        # imágenes fijadas por digest; --with-source clona el código para Semgrep/Trivy
clavis --config lab/targets.json run --execute --zap
clavis lab status
clavis lab down [--purge]          # --purge borra también lab/
```

`lab/targets.json` ya trae la autorización, la red de loopback, la CA y la imagen de Juice Shop. Con el laboratorio en marcha, `CLAVIS_LAB=1 python3 -m unittest tests.test_lab_integration` ejecuta una prueba de extremo a extremo.

## Desarrollo

```bash
python3 -m unittest discover -s tests
```

GitHub Actions ejecuta los tests con Python 3.10 a 3.13 (`.github/workflows/ci.yml`, acciones fijadas por SHA).

Organización del código: `clavis/scope.py` (alcance y autorización), `runners.py` (planificación, ejecución y auditoría), `webcheck.py` (cabeceras, TLS, security.txt), `dnscheck.py`, `parsers.py` (normalización de salidas), `findings.py` (modelo de hallazgo), `enrich.py` (correlación, KEV, EPSS y prioridad), `explain.py` (lenguaje claro y agrupación en acciones), `report.py` y `report_html.py` (MD/HTML/JSON/SARIF), `history.py` (triaje y comparación), `exports.py` (CSV e historial), `discover.py`, `assist.py`, `lab.py` y `cli.py`.
