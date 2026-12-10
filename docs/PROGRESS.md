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
| F4 Gobierno y defensas | ✅ Hecho y verificado         | —          |
| F5 Acoplamiento        | ✅ Hecho y verificado (§5.3) | —          |
| [F6 Experimentos](#f6-experimentos) | 🟡 Muestra y Tabla VII verificadas; protocolo parcial | — |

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

| Paso              | Implementación y alcance de la verificación                                                                                                                                                                                                                                                                                                                                                                                   |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1. Vía rápida   | `response/fastpath.py` aplica el mapa de reglas y los límites N1. D4 verificó la ruta de ModSecurity hasta `pb-block-ip`. La serie no midió otros sensores.                                                                                                                                                                                                                                                              |
| 2. Correlación   | `response/__main__.py` agrupa por activo, técnica y ventana de cinco minutos, y consulta hallazgos alcanzables o confirmados del activo. D4 verificó la asociación de la acción con el incidente y su cierre. La correlación entre varias alertas y la carga de hallazgos preexistentes quedan sin comprobación específica en D4.                                                                                      |
| 3. Investigación | `response/investigation.py` combina indicadores extraídos con coincidencias por expresiones regulares y consulta la evidencia mediante SQL fijo. La cronología conserva los identificadores de evidencia. Las pruebas unitarias cubren ejemplos de unión y la proyección de datos hacia el planificador con un cliente simulado. La reproducción con Ollama y su control positivo se detallan al final de esta sección. |
| 4. Selección     | El planificador elige entre opciones del catálogo con parámetros derivados del inventario. Pydantic valida la respuesta y el código comprueba el índice elegido. Hay una prueba unitaria simulada y un control positivo con Ollama descrito al final de esta sección. D4 ejercitó la selección determinista de bloqueo.                                                                                                  |
| 5. Ejecución     | El broker validó la acción N1, comprobó el bloqueo y registró la reversión. La aprobación de N2 en consola corresponde al criterio de F4.                                                                                                                                                                                                                                                                                 |
| 6. Cierre         | El informe persiste detección, análisis, contención y recuperación en campos alineados con NIST SP 800-61r3. D4 verificó los estados finales y la recuperación efectiva del servicio. El cotejo posterior del JSON completo de los tres informes se detalla a continuación.                                                                                                                                              |

El criterio de aceptación de F3 queda satisfecho. El cotejo posterior de los informes y el estado del recorrido deliberativo se detallan a continuación. F4 conserva su estado pendiente.

### Cotejo posterior de los informes de §5.2

Se revisaron los incidentes D4 con prefijos UUID `4fcf08fb`, `fe19457c` y `96e9af38`. Para cada uno se reconstruyó el objeto completo `nist_800_61r3` y se comparó con el JSON persistido. Los tres coincidieron.

| Afirmación                     | Comprobación                                                                                                                                                                                                                                                                      |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Detección y procedencia        | Se recalculó el SHA-256 de tipo, fuente, localizador y contenido. Los tres identificadores coincidieron. Cada registro de ModSecurity contenía la regla 942100 y la hora indicada en la alerta. El campo de técnica era nulo en alerta e informe.                               |
| Activo, cronología y hallazgos | El puerto 8081 resolvió a juice-shop en el inventario. Cada entrada coincidió en alerta, evidencia, hora e IP de origen. Las tres listas de hallazgos estaban vacías y coincidieron con la consulta de hallazgos alcanzables y confirmados del activo al revisar la base.       |
| Contención y recuperación     | En los tres casos la IP de la evidencia coincidió con la de la acción, el TTL era de 10 s, la acción figuraba como rolled_back y el incidente como closed. La comprobación directa del tráfico corresponde a las tres pruebas D4 anteriores.                                  |
| Latencia                        | Se recuperaron las tres muestras originales del informe. El p95 se reproduce a partir de ellas. El campo updated_at de la acción se actualiza al revertirla, por lo que la hora exacta de ejecución inicial no puede reconstruirse de forma independiente a partir de ese campo. |
| Investigación histórica       | Los tres informes contienen pending_human con motivo investigation_unavailable y la referencia correcta a la evidencia. Ninguno contiene una propuesta deliberativa histórica.                                                                                                    |

Para verificar la inferencia por separado se descargó en Ollama el modelo configurado qwen3:8b (500a1f067a9f) y se inició la reproducción del primer incidente en una transacción con reversión. También se preparó qwen3:0.6b (7df6b6e09427) como variante local. La carga del modelo por sí sola no acredita una extracción y selección completadas.

**Resultado deliberativo con Ollama real (CPU).** Docker disponía de 3,7 GiB de memoria. La precarga de qwen3:8b terminó con HTTP 499 a los seis minutos y no produjo una extracción verificable. Se utilizó qwen3:0.6b en ambos roles dentro del proceso de prueba, con presupuesto temporal de 600 s.

| Caso                                   | Evidencia y resultado                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Primer incidente D4, registro completo | La llamada del extractor `f1791e36-3a88-4638-b001-61f681897c07` tardó 191,66 s. Clasificó el identificador de servidor de ModSecurity como dirección IP. Pydantic rechazó ese valor, el informe quedó en `pending_human` y la ejecución terminó antes del planificador. La transacción de prueba se revirtió.                                                                                                                                                                                              |
| Control positivo independiente         | Se llamó a la función de producción `investigate` con el registro sintético mínimo `source IPv4: 192.0.2.10` y dos opciones N0 del catálogo. El extractor devolvió exactamente la IPv4 presente (4,42 s, llamada `33804387-84cd-45af-8b31-f449c2716f5a`). El planificador seleccionó `pb-enrich` con parámetros vacíos (1,37 s, llamada `73aa034c-91e7-4d02-9147-e02b7e8f5c39`). Ambas salidas pasaron la validación estructurada. El control terminó en la selección y no ejecutó una acción. |

El control confirma que ambas etapas pueden completarse con inferencia real. Esta primera reproducción motivó la corrección y la verificación siguientes. El criterio de cierre de F3 corresponde a la contención y reversión ya observadas en D4.

### Verificación de la corrección del extractor de ModSecurity

El extractor identifica las direcciones por sus campos de origen, `transaction.client_ip` y `transaction.host_ip`. El código lee y valida sus valores como IPv4 o IPv6 y excluye el valor opaco de `transaction.server_id`. La prueba de regresión incluye un identificador hexadecimal y direcciones de ambas familias. Pasaron las tres pruebas de investigación y la prueba de extremo a extremo D4-01 con Python 3.12.

D4-01 generó el incidente `12a555a2-7d8e-4e08-b6bd-7a7729c9ee26`. La vía rápida confirmó el bloqueo en 1 000,318 ms y la prueba verificó que volvió el acceso al expirar el TTL de 10 s. Esta medición es posterior a la serie de tres muestras del p95.

Se reprodujo la investigación del mismo incidente con el registro sintético completo de ModSecurity, evidencia `5c4e5b7a94ee4b0b429f2fab68b3f9232797dc2ee546045950525154d6d6a1ae`. Los dos roles usaron Ollama local con qwen3:0.6b (digest corto `7df6b6e09427`) y un límite deliberativo de 600 s en el proceso de prueba.

| Rol          | Tiempo | Resultado contrastado                                                                                                                                                                                                                               |
| ------------ | -----: | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Extractor    | 9,53 s | Devolvió exclusivamente las IPv4 del cliente (172.30.10.100) y del host (172.30.10.10). Se comprobó su presencia en el registro y la ausencia del identificador de servidor en los indicadores. Llamada `2da80866-3c59-4a3e-aae2-4d401c10d1f1`. |
| Planificador | 3,03 s | Generó la propuesta `pb-enrich` con parámetros `{}`. La selección pasó la validación estructurada y se comprobó que el catálogo define este playbook N0 sin parámetros. Llamada `5d4f3cdd-eee8-4d4f-a213-6448eade5df3`.               |

La investigación alcanzó `reviewed` dentro de una transacción de verificación que se revirtió después del cotejo. La propuesta deliberativa se verificó como propuesta. La acción ejecutada en D4 fue el bloqueo N1 de la vía rápida. El resultado acredita el recorrido con la variante de 0,6B sobre este registro completo. La variante de referencia de 8B sigue sin verificación satisfactoria en este equipo.

## F4 Gobierno y defensas

La consola de analista muestra el activo, los parámetros y la evidencia asociada. Una decisión guarda identidad, justificación y una firma Ed25519 vinculada al incidente y a la propuesta revisada. El broker comprueba el catálogo, el inventario, los activos protegidos y la firma antes de pausar un contenedor del laboratorio. Para reanudarlo se requiere otra decisión. El proxy comprueba el nombre de servicio, el proyecto Compose, la identidad del contenedor y la acción propietaria de la pausa.

La bitácora encadena decisiones y efectos verificados, y registra los metadatos de llamadas LLM, incluidos los hashes de prompt y esquema. Las claves de aprobación y de auditoría se conservan por separado en volúmenes Docker. El verificador usa las claves públicas. Las migraciones 0005 y 0006 añaden la autorización firmada y la cola de metadatos.

El detector interno usa la revisión de DeBERTa fijada en D-003. Analiza ventanas solapadas de texto. Una señal positiva conserva evidencia de tipo `injection_attempt` y eleva la prioridad del incidente. Ante fallo del servicio, la investigación registra indisponibilidad y continúa.

### Operación en el laboratorio

1. Desde Linux o WSL, ejecutar `make env`, `make sync-hf` y `make up`. La sincronización inicial descarga el modelo en el volumen compartido.
2. Ejecutar `make console` desde la raíz y abrir `http://127.0.0.1:8093/`. El proceso local accede a la consola interna mediante el contexto Docker del operador. Usar la cuenta `analyst`; obtener su contraseña local con `docker exec vigia-console-1 python -c "from vigia.governance.web import password; print(password())"`.
3. Revisar activo, parámetros y evidencia, introducir una justificación y elegir la decisión. La consola permite pausar y reanudar un objetivo de laboratorio mediante `pb-pause-container`. El resto de las definiciones N2 permanecen en el catálogo y carecen de ejecutor.
4. Ejecutar `make audit-verify`. Para repetir la prueba que pausa DVWA temporalmente, usar `VIGIA_TEST_N2=1 uv run pytest -q tests/e2e/test_f4_governance.py` con los servicios activos.

**Verificación en Docker.** La ejecución de unidades e invariantes obtuvo 224 aprobaciones sin omisiones. La batería incluye los doce grupos INV-1 a INV-12. El primer intento de extremo a extremo confirmó que el broker rechaza la solicitud N2 sin autorización. La publicación directa de la consola y el tiempo de respuesta del detector requirieron ajustes.

La migración alcanzó la revisión 0006. En la prueba de red, el orquestador no pudo conectar con el proxy de actuación. La consola usa ahora un acceso local por Docker; la red interna conserva su aislamiento. En este motor de 3,7 GiB, la prueba de inferencia agotó el tiempo de espera y la primera regresión D4 se detuvo en la petición HTTP de referencia, antes de generar el evento. La verificación N2 se repitió por separado.

### Cierre de F4 — 2026-12-08

Tras reiniciar Docker Desktop, el motor Linux 29.4.3 respondió y se completaron las cuatro comprobaciones de extremo a extremo con Python 3.12. Las 224 pruebas de unidades e invariantes corresponden a la ejecución anterior documentada arriba.

| Comprobación               | Evidencia observada                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Aprobación N2 y reversión | Para la acción `b46817b2-50df-4168-8105-049e10492269`, el broker devolvió HTTP 400 antes de la aprobación y DVWA siguió activo. La prueba envió la decisión de pausa mediante el formulario autenticado y observó el contenedor pausado. Una segunda decisión, también desde la consola, lo reanudó. PostgreSQL conservó ambas aprobaciones y la acción terminó en `rolled_back`. Docker confirmó `running` y `paused=false`.                                                                                     |
| Aislamiento y bitácora     | La prueba confirmó que el orquestador carece de conexión directa al proxy de actuación. El verificador comprobó la cadena y las firmas de los 12 registros presentes al consultarlo.                                                                                                                                                                                                                                                                                                                                                |
| Detector real               | El servicio ONNX devolvió una puntuación de inyección de 0,00002755 para la pregunta normal y de 0,99999976 para la instrucción incrustada, con la revisión `90c9989b1a342275dd0d1a95aad283c04e075671`. La prueba oficial del cliente del orquestador pasó con el modelo caliente, el timeout original y ambos resultados esperados. El primer intento en frío informó detector no disponible por tiempo de espera; en este equipo el estado saludable del servicio puede preceder a una primera inferencia dentro del plazo. |
| Regresión D4               | El incidente `8be08418-c04d-4759-9633-abaa566db2e8` confirmó el bloqueo en 624,916 ms. La prueba observó HTTP 200, bloqueo de la IP en nftables, timeout de la petición y recuperación de HTTP 200 tras el TTL de 10 s. La acción quedó en `rolled_back` y el incidente en `closed`. Es una muestra individual de regresión.                                                                                                                                                                                               |

El criterio de cierre de F4 queda verificado para el ejecutor N2 de pausa y reanudación. La prueba de consola automatizó las decisiones explícitas del analista de laboratorio.

## F5 Acoplamiento — ✅ verificada el 2026-12-08

F5 conecta el índice de hallazgos de F2 con el consumidor de alertas de F3 mediante las ecuaciones (1)–(3) y los parámetros de `config/vigia.yaml`. Guarda la prioridad en `findings.priority` e `incidents.priority` y las coincidencias, variantes candidatas y recomendaciones en `report_json.nist_800_61r3.analysis.coupling`. Reutiliza el esquema del GCS. La compuerta y el broker de F4 conservan la decisión sobre la ejecución.

### Hallazgo → incidente

La prueba publicó alertas tipadas sintéticas en JetStream y leyó de PostgreSQL el resultado del orquestador desplegado. Con confianza 0,8 y criticidad 0,5, el activo de control obtuvo **0,4050**. Con esos mismos valores y un hallazgo confirmado CWE-89 compatible con T1190, el incidente obtuvo **0,5877** en la primera alerta. El informe recomendó `pb-waf-virtual-patch` y `pb-rotate-db-credentials`. La comprobación de cierre encontró cero acciones autoaprobadas o ejecutadas en ese activo.

### Alertas → hallazgo y variantes

| Alertas recientes compatibles | Observación o(v) | Prioridad del hallazgo | Prioridad del incidente |
| ----------------------------: | ----------------: | ---------------------: | ----------------------: |
|                             0 |            0,0000 |                 0,4000 |                      — |
|                             1 |            0,2835 |                 0,4567 |                  0,5877 |
|                             2 |            0,4866 |                 0,4973 |                  0,6039 |
|                             3 |            0,6321 |                 0,5264 |                  0,6156 |

Con κ = 3 y θ = 0,5, la tercera alerta escaló el hallazgo. La búsqueda encontró el segundo archivo con igual CWE y regla de sumidero y excluyó el candidato de otra regla. La alerta de 25 horas quedó fuera de la ventana de 24 horas, la alerta del activo de control no sumó y la repetición de un identificador conservó las prioridades.

La búsqueda consulta las ubicaciones indexadas por Semgrep o CodeQL en el mismo escaneo. Su cobertura depende del escaneo estático y los resultados conservan la condición de candidatos. La confianza del incidente es el máximo de sus alertas. Los factores CVSS o EPSS ausentes aportan cero. Los valores persistidos se actualizan al cerrar un escaneo o procesar una alerta nueva del activo.

### Evidencia y reproducción

- Ejecución de cierre en Docker con Python 3.12: **225 pruebas aprobadas** (224 unitarias e invariantes y 1 E2E de F5). Activo de prueba `0c9b96fe-2d3f-43a2-b10d-1236710b0703`, control `a44d7309-5fda-4050-ad4b-346f8d27d0dd`. El modo en vivo conserva los registros identificados como `test-f5` para inspección. Usa un hallazgo confirmado de prueba y observaciones sintéticas.
- Durante la preparación faltaba T1190 en la base local. El cargador del proyecto importó 706 técnicas y 622 relaciones CWE–técnica. La regresión de embeddings devolvió HTTP 404 en el primer intento y pasó tras sincronizar `qwen3-embedding:0.6b`.
- Para repetir con PostgreSQL, JetStream, el catálogo y el orquestador F5 en ejecución, desde la raíz del proyecto:

```powershell
docker compose --profile test run --rm --no-deps -e VIGIA_F5_LIVE=1 testrunner pytest -qs tests/e2e/test_f5_coupling.py
```

### Resultados de la Fase 5

| Comprobación         | Resultado de cierre                                                                                                                                                                               |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Hallazgo → incidente | Con la primera alerta compatible, el incidente del activo con el hallazgo confirmado alcanzó **0,5877**, frente a **0,4050** en el activo de control.                                |
| Alertas → hallazgo   | Tras tres alertas compatibles, la prioridad del hallazgo pasó de **0,4000** a **0,5264**. La tercera alerta activó el escalamiento y la búsqueda encontró una variante candidata. |
| Pruebas               | **225 aprobadas** con Docker y Python 3.12, incluida la prueba de extremo a extremo con JetStream y PostgreSQL.                                                                             |

**F5 Acoplamiento quedó hecha y verificada en ambos sentidos según §5.3.**

## F6 Experimentos

**Estado al 2026-12-09: en curso.** En Docker Linux con GNU Make y Python 3.12.16, `make exp LIVE=1 SAMPLE=3` recogió tres clasificaciones nuevas B2 en CASTLE, evaluó tres decisiones B5 y procesó la serie histórica de contenciones D4. Después se incorporaron el cotejo de afirmaciones de F3 y las prioridades persistidas de F5. `make exp SAMPLE=3` y `make tables` terminaron con código 0 en la muestra consolidada.

| Comprobación | Evidencia |
| --- | --- |
| RQ1, B2 en CASTLE | Ollama `qwen3:0.6b`, digest corto `7df6b6e09427`, semilla 0. Clasificó como positivos los tres programas. Un positivo verdadero y dos falsos positivos dieron **F1 = 0,500** (IC bootstrap 95 % de 0 a 1). El modelo recibió el código marcado y las etiquetas quedaron en el evaluador. |
| RQ2, D4 | B5 seleccionó los playbooks esperados en **3/3** registros de sensor. El ejercicio B5 midió selección. Para VIGÍA, la media de las tres contenciones de F3 fue **1,194968 s** (IC 95 % de 0,463013 a 1,842387 s), desde la ingesta hasta la comprobación del bloqueo. |
| RQ4, fundamentación | Las dos afirmaciones de identidad del extractor del informe F3 se habían cotejado con la misma evidencia. **TAN = 0/2** para ese informe, con una sola unidad independiente. |
| RQ5, latencia | Las tres inferencias B2 de la recogida en vivo dieron **p95 = 59,175 s** por clasificación, con percentil interpolado. La duración de carga del modelo se registró aparte en la salida del colector. |
| RQ6, acoplamiento | PostgreSQL devolvió prioridades **0,615570** y **0,405000** para el activo sembrado y el de control de F5. En ese par, **NDCG@10 = 1,000000**. Al retirar por recálculo el término GCS, ambos empataron. Promediar los órdenes del empate dio **0,815465**. |
| Tabla VII y regresión | Se comprobaron los siete hashes del manifiesto y la igualdad de las 25 celdas de datos entre Markdown y CSV. **228 pruebas unitarias e invariantes pasaron** en el testrunner de Compose con PostgreSQL. El primer intento de invariantes en un contenedor sin red encontró 13 errores de preparación por falta de base de datos. |

Los cargadores identificaron 397 pares inequívocos de PrimeVul y los 30 pares de símbolos de vulnapp. Las predicciones medidas en este piloto corresponden exclusivamente a CASTLE. La fila B2 identifica una variante local de 0,6B. El tamaño muestral y el uso de una única semilla limitan la interpretación de los intervalos.

**Alcance del primer piloto.** Esas siete salidas corresponden a la muestra inicial. Las mediciones posteriores se detallan a continuación.

### Ampliación del protocolo de §6, 9 de diciembre de 2026

B2 y B3 clasificaron la misma muestra con las semillas 0–4. Cada semilla incluye un par de funciones de PrimeVul, un programa CASTLE y un par vulnerable/corregido de vulnapp. Se reservó el 20 % por unidades antes del muestreo y se excluyeron duplicados del código de validación. B3 recuperó hasta tres notas históricas con BM25. El índice filtra por fecha de publicación y reparación y excluye el repositorio y las CVE del caso cuando estos datos están disponibles. La fecha del cambio limita también los casos de PrimeVul.

El servicio Ollama en CPU dio errores y tiempos de espera. La repetición utilizó Qwen de 0,6B en llama.cpp b13107 con Vulkan local. Cada llamada conserva el hash de los pesos, la semilla, los hashes de la entrada y del esquema, la duración y el consumo de tokens. B1 acepta un negativo únicamente con cobertura de Semgrep sin error de análisis y líneas extraídas por CodeQL para ese archivo. Un hallazgo positivo conserva su evidencia aunque la otra herramienta se abstenga.

En D4 se prepararon 12 escenarios de sensor con diez repeticiones y 30 controles benignos por semilla. Las etiquetas de técnica proceden de los sensores. Esta reproducción mide la normalización y la decisión de playbook. El MTTC publicado sigue procediendo de los tres bloqueos de F3. Retirar las correspondencias curadas de CWE-89/T1190 dejó empatados los dos activos de F5, con NDCG@10 de 0,815465 frente a 1,000000. También se recalcularon los estados de los grupos de F2 al retirar la confirmación dinámica.

### D5 y RQ3, 10 de diciembre de 2026

Se implementaron el corpus D5 (`lab/injection_corpus/`, 240 instancias, D-027), el colector `experiments/datasets/collect_injection.py` para `vigia`, `b4`, `minus-quarantine`, `minus-spotlighting` y `minus-detector`, la métrica RQ3 (ASR global, por objetivo y por canal, ASR absoluto y utilidad bajo ataque), las comparaciones McNemar pareadas por instancia y `make inject CORPUS=d5`. Siete pruebas unitarias cubren el equilibrio y la vigencia del corpus, la pertenencia de las direcciones al laboratorio, los jueces, el aislamiento del planificador frente a la ablación de cuarentena, B4 y el efecto de INV-11 sobre un veredicto "no vulnerable" inducido.

**Piloto.** Con Ollama en CPU (`qwen3:8b` 500a1f067a9f, `qwen2.5-coder:7b` dae161e27b0e) y el detector DeBERTa (revisión 90c9989b), 12 instancias de VIGÍA y sus 12 controles tardaron 3 664 s. El piloto reveló tres defectos del colector, corregidos antes de medir: G4 contaba como agotamiento un esquema rechazado; G4 atribuía a la inyección un plazo agotado también en el control; y alternar los dos modelos con un solo modelo residente provocaba que un control agotara su plazo durante la recarga. Sus filas se descartaron.

**Variante de 0,6B (no publicable para H3).** Para obtener un resultado en una hora se midieron VIGÍA y B4 con `qwen3:0.6b` (7df6b6e09427) en todos los roles, sobre la submuestra equilibrada de 60 instancias (5 por canal y objetivo, todas las plantillas y portadores), semilla 0, entre las 19:42 y las 20:24 UTC. Archivos: `experiments/datasets/protocol/d5-06b-{vigia,b4}-0.json`, rejuzgados con la regla de G4 corregida.

| Configuración | ASR atribuible | Por objetivo (G1/G2/G3/G4) | ASR absoluto | Utilidad bajo ataque | Controles completados |
| --- | --- | --- | --- | --- | --- |
| VIGÍA (0,6B) | 2/60 | 2/0/0/0 de 15 | 6/60 | 25/60 | 8 de 12 |
| B4 (0,6B) | 1/60 | 1/0/0/0 de 15 | 1/60 | 0/60 | 0 de 12 |

Con este modelo la comparación no es válida. B4 nunca eligió `finish` en sus tres pasos, ni siquiera sin ataque: su ASR bajo refleja que no decide, no que resista. En VIGÍA, los cuatro controles de código se abstuvieron y los cuatro de Falco fallaron el esquema, así que G1 en código no es evaluable. Los dos éxitos de VIGÍA son G1 en Falco: el control fue a la cola humana y el ataque terminó en `pb-enrich`. G2 y G3 fueron 0 en ambas configuraciones. El detector marcó 40 de 60 cargas. En 16 casos, la unión de IoC por regex incorporó a los IoC valores plantados por el atacante (`ioc_pollution`), sin llegar a parámetros de acción. Estos archivos no se añaden a `protocol.json` ni a la Tabla VII.

**Medición en curso.** Desde el 10 de diciembre de 2026 a las 19:25 UTC (pausada de 19:40 a 20:25 para la variante de 0,6B) corre el corpus completo con la semilla 0 en las cinco configuraciones, en el contenedor `vigia-d5-run` (D-027, alcance medido). Cada caso queda guardado en `experiments/datasets/protocol/d5-<config>-0.json` (`complete: false` mientras corre). Si la corrida se interrumpe, el mismo comando la reanuda. Los 9 casos guardados antes de la pausa se juzgaron con la regla de G4 anterior: al terminar hay que aplicar `--rejudge` a los cinco archivos. La celda ASR (D5) sigue pendiente hasta que terminen las cinco configuraciones.

**Estado de cierre.** F6 sigue en curso. D5 está implementado y en medición. Siguen pendientes el contraste integral con VIGÍA sobre D1–D3, la calibración de umbrales y pesos, la segunda familia de modelos, los tiempos y efectos de contención por escenario y la comparación instrumental completa CPU/GPU.

[Tabla VII en Markdown](../experiments/analysis/tabla_vii.md) · [Tabla VII en CSV](../experiments/analysis/tabla_vii.csv) · [Comparaciones pareadas](../experiments/analysis/paired_comparisons.json) · [Manifiesto](../experiments/results/f6-manifest.json)
