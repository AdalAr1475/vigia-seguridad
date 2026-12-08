# Estado por fase

Leyenda: ✅ hecho y verificado · 🟡 en curso · ⚠️ degradado (interfaz implementada, pieza no operativa en este hardware) ·
⏳ pendiente · 🔬 implementado pero no verificado en este equipo.

Hardware de este equipo y decisiones: ver `docs/DECISIONS.md`.

| Fase                   | Estado                        | Tag         |
| ---------------------- | ----------------------------- | ----------- |
| F0 Base                | ✅                            | `phase-0` |
| F1 Laboratorio y GCS   | ✅                            | `phase-1` |
| F2 Detección          | ✅                            | `phase-2` |
| F3 Respuesta           | ✅ Hecho y verificado (D4-01) | —          |
| F4 Gobierno y defensas | ⏳                            | —          |
| F5 Acoplamiento        | ⏳                            | —          |
| F6 Experimentos        | ⏳                            | —          |

---

## F0 Base — ✅ cerrada el 2026-12-05

**Criterio de hecho:** `make up` levanta todo sano y un test hace una llamada estructurada válida contra el servidor real.
**Verificación:** `make up` (PROFILE=cpu) → `postgres`, `nats`, `llm-cpu` en `healthy`. `make test` → 50/50 en verde dentro de la red
`core` (unit 24, invariantes 21, integración 5), incluidas llamadas estructuradas reales a `qwen3:8b` y `qwen2.5-coder:7b`.
`make lint` limpio (ruff, formato, `mypy --strict`).

| Pieza                                                         | Estado  | Notas                                                                                                            |
| ------------------------------------------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------- |
| Repo, `uv` workspace, ruff, mypy `--strict`, pytest       | ✅      | `make lint`, `make test-unit`                                                                                |
| Makefile (objetivos de §7)                                   | ✅      | Los de fases futuras fallan con código 2 y mensaje explícito                                                   |
| `postgres` (pgvector 0.8.7, pg16)                           | ✅      | healthcheck `pg_isready`; extensión `vector` disponible                                                     |
| `nats` 2.15.3 con JetStream                                 | ✅      | healthcheck `/healthz?js-enabled-only=true`                                                                    |
| `llm-cpu` (Ollama 0.40.21 + offload GPU)                    | ✅      | RTX 3050 detectada (CUDA); `qwen3:8b` 63 % GPU, `qwen2.5-coder:7b` 79 % GPU; nube de Ollama desactivada      |
| `llm-gpu` / `llm-gpu-coder` (vLLM v0.34.0)                | 🔬      | perfil `gpu`; requiere 16–24 GB de VRAM (D-001)                                                               |
| `model-sync` / `hf-sync` (perfil `sync`, único egress) | ✅ / 🔬 | `model-sync` probado; `hf-sync` se ejercita en F4                                                            |
| `vigia.llm.client`                                          | ✅      | sin tools, JSON Schema + Pydantic, `claim_rejected`, presupuestos de tiempo/tokens, precarga (D-010), registro |
| Modelo de segunda familia `llama3.1:8b`                     | ✅      | descargado (4,9 GB) en el reintento; se usa en F6                                                                |

**Invariantes con tests desde F0** (capa disponible hoy; se completan en sus fases):
INV-2 (sin tools, esquema, rechazo; también contra el servidor real), INV-4 (estático: nadie salvo el proxy monta `docker.sock`),
INV-9 (estático + sondeo real: sin egress desde `core`; nube de Ollama desactivada), INV-10 (toda falla del LLM o de carga lanza).

**Mediciones de F0 (para contexto, no son resultados de RQ5):** carga en frío de `qwen3:8b` 77,8 s y de `qwen2.5-coder:7b` 182 s,
ambas con una descarga de modelos concurrente; inferencia en caliente ≈ 6–10 tokens/s.

**Hallazgos que cambian el diseño:** D-010 (precarga explícita fuera del presupuesto deliberativo), D-011 (Ollama no aplica
`pattern` en la decodificación guiada → valores cerrados como `enum`).

## F1 Laboratorio y GCS — ✅ cerrada el 2026-12-05

**Criterio de hecho:** un ataque de prueba produce una alerta tipada en BD en < 2 s.
**Verificación:** `make e2e` → 10 inyecciones SQL desde `attacker` a través del gateway; cada una produce 3 alertas tipadas
(ModSecurity/CRS 942100, Sigma, Suricata sid 9100001) con activo `juice-shop` y técnica `T1190`. Latencia envío→`ingested_at` de la
primera alerta: mín 0,074 s, p50 0,158 s, máx 0,70 s (`experiments/results/f1/alert_latency.json`). `make test` → 123/123 (reglas
Suricata/Falco validadas con los motores fijados, unit, invariantes, integración con LLM real). `make e2e` → 16/16. `make lint` limpio.

| Pieza                                                         | Estado       | Notas                                                                                                                                                                    |
| ------------------------------------------------------------- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Migraciones Alembic 0001–0003 (`make migrate`)             | ✅           | tablas de §4 salvo `embeddings` (F2, con el modelo de embeddings); estados por `CHECK`                                                                              |
| Evidencia inmutable y direccionada por contenido              | ✅           | `CHECK id = sha256(kind␟source␟locator␟content)`; triggers anti UPDATE/DELETE/TRUNCATE también para el dueño                                                      |
| Rol `vigia_app`                                             | ✅           | solo SELECT/INSERT en `evidence` y `audit_log`; sin DDL; contraseña por parámetro enlazado                                                                         |
| `inventory.yaml`, `protected_assets.yaml`                 | ✅           | k(a), x(a), IPs, puerto del gateway, rutas normalizadas; sincronizado a `assets` por `ingest`                                                                        |
| Gateway (nginx + ModSecurity 3 + CRS 4.25 + nftables)         | ✅           | único puente `lab_edge`↔`lab_target` (D-012); set `block4/block6` con timeout listo para F3                                                                      |
| Objetivos `juice-shop`, `dvwa`, `vulnapp` (esqueleto)   | ✅ / 🟡      | `vulnapp` con sus 30 vulnerabilidades se construye en F2                                                                                                               |
| Suricata 8.0.8 (br-edge, br-lab)                              | ✅           | 7 reglas locales con metadata ATT&CK; corre como uid 998                                                                                                                 |
| Falco 0.45.2 modern eBPF                                      | ⚠️ parcial | detecta (p. ej. `Terminal shell in container`); sin mitigación TOCTOU (faltan tracepoints `sys_enter_open*` en el kernel WSL2); alertas sin activo hasta F3 (D-016) |
| fluent-bit 5.2.1 → NATS `alerts.raw.*`                     | ✅           | líneas crudas, `flush 0.2`                                                                                                                                            |
| `ingest` → `evidence` + `alerts` → `alerts.typed.*` | ✅           | idempotente, solo campos tipados hacia el bus (D-013)                                                                                                                    |
| Sigma (5 reglas web) con pySigma                              | ✅           | SQLi, XSS, traversal, inyección de comandos, UA de escáneres                                                                                                           |
| `catalog-sync` + `catalog-load` (`make sync-catalogs`)  | ✅           | 706 técnicas; `cwe_technique_map` 622 aristas (597 CAPEC + 25 curadas, D-014/D-015)                                                                                   |
| Red aislada verificada                                        | ✅           | estático + sondeos reales: sin Internet desde `core` ni desde el laboratorio; atacante sin acceso directo a objetivos ni al núcleo                                   |

**Invariantes con tests nuevos en F1:** INV-8 (almacenamiento append-only: rol de la app sin permisos de mutación, triggers que
bloquean al dueño), INV-9 (topología del laboratorio estática + sondeos dinámicos desde `attacker`, `vulnapp` y `gateway`).

**Hallazgos que cambian el diseño:** D-015 (los mapeos oficiales CAPEC/ATT&CK no cubren las CWE web → suplemento curado y marcado),
D-016 (falsos positivos de sensores eliminados en su causa, no con excepciones).

## F2 Detección — ✅ cerrada el 2026-12-08

**Criterio de hecho:** `make scan` publica hallazgos con afirmaciones verificadas, abstenciones y al menos una confirmación dinámica.
**Verificación:** `make scan` (equivalente con `docker compose`, D-017) sobre los tres objetivos; `tests/e2e/test_f2_scan.py` → 5/5 sobre el último escaneo completado de cada activo (afirmaciones verificadas ≥ 1, abstenciones ≥ 1, confirmaciones ≥ 1 con evidencia de ZAP y r = 1; cada afirmación publicada se recomprueba contra la evidencia guardada; las rechazadas llevan motivo). Unit + invariantes + integración → 235/235 dentro de `core` (incluidas llamadas reales al adjudicador y al modelo de embeddings). ruff y `mypy --strict` limpios.

Equipo de esta fase: i7-1355U, 24 GB, **sin GPU** (D-017). Latencias no comparables con H5.

| Pieza                                                                                         | Estado            | Notas                                                                                                                                        |
| --------------------------------------------------------------------------------------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `vulnapp` con 30 vulnerabilidades en 8 CWE + variante `fixed`                             | ✅                | verdad de base fuera del árbol escaneado (D-018); 19 ataques verificados en vivo contra `app` y bloqueados en `fixed`                   |
| Código de los objetivos (`make targets`)                                                   | ✅                | extraído de las imágenes fijadas (D-019): Juice Shop 916 archivos, DVWA 585                                                                |
| `scanner` (Semgrep CE 1.188.0, CodeQL 2.27.6, Syft 1.57.2, Grype 0.122.1)                   | ✅                | sin red en el escaneo; reglas fijadas por commit; BD de Grype vía `make sync-grype-db` (D-026)                                            |
| Normalización SARIF → `findings`, corte de código → `evidence` + `finding_evidence` | ✅                | `codeFlow` de CodeQL; si no, función contenedora (tree-sitter: Python, JS, TS, PHP) + llamadores; ventana para código a nivel de módulo |
| RAG de conocimiento CWE (pgvector)                                                            | ✅                | 956 debilidades de CWE 5.0 con `qwen3-embedding:0.6b` (dim 1024) (D-022)                                                                   |
| Adjudicador en cuarentena (`qwen2.5-coder:7b`)                                              | ✅                | spotlighting, `enum` para líneas y CWE admisibles, k=1 → k=5 a T=0,7; confianza sin calibrar hasta F6 (D-023)                            |
| Verificador determinista + acuerdo Ec. (4) + tabla de estados                                 | ✅                | afirmación no sustentada → rechazada y registrada, hallazgo en abstención (D-021)                                                         |
| Confirmación dinámica con ZAP 2.17.1                                                        | ✅                | listeners DAST del gateway en `DetectionOnly`, API solo en `tools` (D-020); `confirmed` exige afirmación de ZAP verificada            |
| SCA (Syft + Grype)                                                                            | ⚠️ degradado    | aplicabilidad a nivel de paquete importado, no de función vulnerable (D-025)                                                                |
| Detector de inyección                                                                        | ⚠️ pendiente F4 | interfaz y efectos de INV-11 implementados; `NoDetector` informa "no disponible" (D-024)                                                   |
| Embeddings en perfil `gpu` (vLLM)                                                           | 🔬                | implementado, servidor sin desplegar (D-022)                                                                                                 |
| Confirmación dinámica en DVWA                                                               | ⚠️              | requiere sesión: sin endpoints en el inventario                                                                                             |

**Resultados de los escaneos (último escaneo completado de cada activo; `experiments/results/f2/<activo>/<scan_id>.json`):**

| Activo     | Escaneo      | Grupos adjudicados (de candidatos) | Estados de los grupos                                | Afirmaciones verificadas / rechazadas | Llamadas LLM (p50)       | Adjudicación |
| ---------- | ------------ | ---------------------------------- | ---------------------------------------------------- | ------------------------------------- | ------------------------ | ------------- |
| vulnapp    | `9463f8c8` | 25 de 25                           | 7 confirmados por ZAP, 5 alcanzables, 13 adjudicados | 91 / 3 (19 de ZAP)                    | 29, todas `ok` (61 s)  | 27,6 min      |
| juice-shop | `2d11a780` | 12 de 63 (`--limit 12`)          | 5 adjudicados, 7 en abstención                      | 70 / 34 (29 de SCA)                   | 40, todas `ok` (44 s)  | 42,5 min      |
| dvwa       | `9847977b` | 12 de 86 (`--limit 12`)          | 12 adjudicados                                       | 21 / 0                                | 12, todas `ok` (105 s) | 24,4 min      |

Confirmaciones de ZAP en `vulnapp`: inyección de comandos en `/tools/ping` y `/tools/dns`, XSS reflejado en `/greet`, `/search` (evade
`strip_scripts` con `<scrIpt>`) y `/error`, path traversal en `/files/read`. SCA de Juice Shop: 121 coincidencias CVE de Grype, 29 con
import directo (adjudicadas con la línea del import como evidencia) y 92 sin él (quedan `candidate`). Las abstenciones de Juice Shop
son del modelo (verificador rechazó la mayoría de las muestras, o acuerdo 0,40 < τ_abs), no de la infraestructura.

**Invariantes con tests nuevos en F2:** INV-1 (`Untrusted[T]`: todo camino de serialización lanza; solo extractor y adjudicador
desenvuelven), INV-2 (el adjudicador manda esquema y nunca herramientas), INV-5 (afirmación sin evidencia o con entidades inventadas
nunca se publica; el e2e lo recomprueba sobre la BD), INV-9 (escáner, ZAP, `scan` y `grype-db-sync` en sus redes), INV-10 (fallo del
LLM o presupuesto agotado → abstención con revisión humana), INV-11 (la detección no suprime el análisis, crea evidencia
`injection_attempt` y fuerza revisión de un `not_vulnerable`).

**Hallazgos que cambian el diseño o el análisis:**

- Ni Semgrep ni CodeQL detectan las 5 SQLi de `vulnapp` (sumidero oculto tras un helper): falso negativo de SAST que se conserva para RQ1 (D-018).
- En ningún escaneo el adjudicador produjo un `not_vulnerable`: dijo "vulnerable" incluso en credenciales de archivos de test
  (`*.spec.ts`) y en código de ejercicios (`data/static/codefixes/`). La capacidad de filtrar falsos positivos es justo lo que mide RQ1;
  queda anotado como observación, no como resultado.
- Con el presupuesto ampliado (D-017), el timeout HTTP también debe ampliarse; con 120 s las llamadas largas fallaban y, por INV-10,
  acababan en abstención. Corregido y cubierto por test.
- Un parámetro de una letra (`q`) hacía inverificable la afirmación de ZAP; `confirmed` ahora exige una afirmación de ZAP verificada (D-021).

---

## F3 Respuesta — ✅ cerrada el 2026-12-08

El criterio de cierre de F3 en `CLAUDE.md` exige que un escenario D4 termine en contención verificada y reversión automática al expirar el TTL. **D4-01 cumplió ese criterio en tres ejecuciones** con Python 3.12.13 y Docker Linux 29.4.3. La prueba de extremo a extremo está en `tests/e2e/test_f3_response.py`.

### Resultado de D4-01

Cada ejecución comenzó con una petición benigna que obtuvo HTTP 200. La prueba añadió un evento sintético de ModSecurity al registro del gateway usando su propietario, `nginx`. Verificó que nftables incorporó la IP `172.30.10.100` al conjunto `block4` y que la misma petición agotó su tiempo de espera. Al vencer el TTL de 10 s, el acceso volvió a dar HTTP 200. PostgreSQL registró la acción como `rolled_back` y el incidente como `closed` en las tres ejecuciones.

| Ejecución | Latencia de contención |
| ---------- | ----------------------: |
| 1          |            1 842,387 ms |
| 2          |            1 279,505 ms |
| 3          |              463,013 ms |

**p95 = 1 786,0988 ms**, calculado en PostgreSQL con `percentile_cont(0.95)` sobre las tres muestras. Quedó **213,9012 ms por debajo del objetivo de 2 000 ms**. El intervalo medido empieza en `alerts.ingested_at` y termina cuando el broker ha comprobado el bloqueo y registra la acción como ejecutada. Las repeticiones respetaron el límite de un bloqueo por activo cada diez minutos. La primera coincidió con el arranque de servicios auxiliares. El percentil describe esta serie de laboratorio.

### Cobertura de la sección 5.2

| Paso              | Implementación y alcance de la verificación                                                                                                                                                                                                                                                                                                                                                  |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1. Vía rápida   | `response/fastpath.py` aplica el mapa de reglas y los límites N1. D4 verificó la ruta de ModSecurity hasta `pb-block-ip`. La serie no midió otros sensores.                                                                                                                                                                                                                             |
| 2. Correlación   | `response/__main__.py` agrupa por activo, técnica y ventana de cinco minutos, y consulta hallazgos alcanzables o confirmados del activo. D4 verificó la asociación de la acción con el incidente y su cierre. La correlación entre varias alertas y la carga de hallazgos preexistentes quedan sin comprobación específica en D4.                                                     |
| 3. Investigación | `response/investigation.py` combina indicadores extraídos con coincidencias por expresiones regulares y consulta la evidencia mediante SQL fijo. La cronología conserva los identificadores de evidencia. Las pruebas unitarias cubren ejemplos de unión y la proyección de datos hacia el planificador con un cliente simulado. Queda pendiente una prueba integral con modelos reales. |
| 4. Selección     | El planificador elige entre opciones del catálogo con parámetros derivados del inventario. Pydantic valida la respuesta y el código comprueba el índice elegido. La prueba unitaria cubre una selección simulada. D4 ejercitó la selección determinista de bloqueo.                                                                                                                     |
| 5. Ejecución     | El broker validó la acción N1, comprobó el bloqueo y registró la reversión. La aprobación de N2 en consola corresponde al criterio de F4.                                                                                                                                                                                                                                                |
| 6. Cierre         | El informe persiste detección, análisis, contención y recuperación en campos alineados con NIST SP 800-61r3. D4 verificó los estados finales y la recuperación efectiva del servicio. La prueba no cotejó todas las afirmaciones del informe con su evidencia.                                                                                                                          |

El criterio de aceptación de F3 queda satisfecho. La validación integral del recorrido deliberativo y del contenido completo del informe sigue abierta como cobertura de §5.2. F4 conserva su estado pendiente.
