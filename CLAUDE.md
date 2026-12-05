# VIGÍA — Guía del proyecto para Claude Code

VIGÍA (Vulnerabilidades e Incidentes Gobernados por Inteligencia Artificial) es la implementación de referencia del artículo
"VIGÍA: IA Defensiva Neuro-Simbólica con LLMs que Acopla la Detección de Vulnerabilidades y la Respuesta a Incidentes"
(`docs/Articulo_IEEE_VIGIA.docx`). Este archivo es la especificación técnica. Si algo aquí contradice al artículo, manda este archivo;
si algo no está aquí, consulta el artículo y registra la decisión en `docs/DECISIONS.md`.

Principio rector: **el LLM propone, lo simbólico dispone.** El LLM adjudica candidatos, extrae datos tipados y elige entre
opciones finitas. Nunca ejecuta comandos, nunca decide solo qué es verdadero y nunca ve datos no confiables con acceso a herramientas.

---

## 1. Invariantes de seguridad (NO NEGOCIABLES)

Cada invariante debe tener al menos un test automatizado en `tests/invariants/`. Un PR que rompa uno no se fusiona.

1. **INV-1 Aislamiento del planificador.** El planificador solo recibe datos confiables o tipados. El texto crudo de código, líneas de
   log, cabeceras HTTP, URLs, nombres de archivo y argumentos de proceso se envuelve en `Untrusted[T]`, cuyo serializador hacia
   prompts del planificador lanza excepción. Solo el extractor y el adjudicador pueden desenvolverlo.
2. **INV-2 LLMs en cuarentena sin herramientas.** Extractor y adjudicador no tienen tools/function calling. Su salida se restringe por
   decodificación guiada a un JSON Schema y se valida con Pydantic; si no valida, se descarta y se registra (`claim_rejected`).
3. **INV-3 Catálogo cerrado.** Solo se ejecutan playbooks de `config/playbooks/` (CACAO 2.0). Ningún texto generado por un LLM se
   ejecuta como comando, script, consulta SQL libre o regla. Las reglas WAF salen de plantillas parametrizadas.
4. **INV-4 Monopolio de actuación.** El `broker` es el único servicio con credenciales de actuación (proxy del socket Docker y API de
   control del gateway). El orquestador no puede alcanzar el socket Docker (verificado por test de red).
5. **INV-5 Afirmaciones con evidencia.** Toda afirmación publicada referencia ≥ 1 `evidence_id` existente y el verificador comprueba
   que el contenido citado contiene las entidades mencionadas. Sin esto, la afirmación no se publica.
6. **INV-6 Compuerta de autonomía.** Ec. (5): ejecución automática solo si nivel ≤ N1, confianza ≥ τ del nivel, parámetros válidos,
   no tocan activos protegidos y hay presupuesto. N2 exige aprobación humana explícita. N3 no existe en el catálogo.
7. **INV-7 Taint.** Un valor derivado de datos no confiables solo puede ser parámetro de acción si (a) pasa un tipo estricto
   (IPv4/IPv6, SHA-256, id de contenedor existente en inventario, ruta HTTP normalizada del inventario), (b) no está en
   `config/protected_assets.yaml` y (c) la acción es ≤ N1. Si no, se requiere aprobación. El texto libre nunca es parámetro.
8. **INV-8 Bitácora encadenada.** `audit_log` es append-only: `h_i = SHA-256(h_{i-1} || canonical_json(record_i))`, firmado con
   Ed25519. Existe `make audit-verify` que recorre la cadena.
9. **INV-9 Laboratorio aislado.** La red `lab_target` es `internal: true`. Los ataques solo se dirigen a servicios del laboratorio. Ningún
   contenedor tiene salida a Internet salvo el job `catalog-sync` (perfil `sync`, ejecutado bajo demanda).
10. **INV-10 Fallo seguro.** Timeout, presupuesto agotado o error del LLM ⇒ el caso va a la cola humana. Nunca se ejecuta una acción
    por defecto.
11. **INV-11 Detección de inyección como señal.** Prompt Guard nunca suprime un análisis. Una detección crea un `Evidence` de tipo
    `injection_attempt`, eleva la prioridad del incidente y fuerza revisión humana de cualquier veredicto "no vulnerable".
12. **INV-12 Extracción redundante.** Los IoC finales = unión(IoC por regex determinista, IoC del extractor validados). El LLM no puede
    eliminar un IoC encontrado por regex.

---

## 2. Arquitectura

Cinco planos (ver Fig. 1 del artículo y `docs/diagrams/*.puml`):

| Plano | Componentes | Servicio(s) |
|---|---|---|
| Simbólico | Semgrep, CodeQL, Syft+Grype, OWASP ZAP; Suricata, Falco, reglas Sigma | `scanner`, `zap`, `suricata`, `falco`, `fluent-bit`, `ingest` |
| Datos | GCS + evidencia + bitácora (PostgreSQL + pgvector); bus de eventos (NATS JetStream) | `postgres`, `nats` |
| Cognitivo | Planificador privilegiado, extractor en cuarentena, adjudicador de código, verificador | `orchestrator`, `llm`, `promptguard` |
| Gobierno | Motor de políticas, consola de aprobación, auditoría | `orchestrator` (módulo `policy`), `console` |
| Actuación | Broker de acciones; gateway con nftables + ModSecurity | `broker`, `docker-socket-proxy`, `gateway` |

### 2.1 Servicios (Docker Compose)

| Servicio | Imagen base (fijar por digest tras verificar el tag vigente) | Redes | Notas |
|---|---|---|---|
| `postgres` | `pgvector/pgvector:pg16` | core | Migraciones con Alembic |
| `nats` | `nats` (JetStream habilitado) | core, sensors | Streams: `alerts.raw`, `alerts.typed`, `findings`, `actions` |
| `llm` | `vllm/vllm-openai` (perfil `gpu`) / `ollama/ollama` (perfil `cpu`) | core | API compatible OpenAI |
| `promptguard` | build propio (Python + transformers) | core | `meta-llama/Llama-Prompt-Guard-2-86M` (modelo con acceso restringido: requiere `HF_TOKEN` y aceptar licencia) |
| `orchestrator` | build propio (Python 3.12) | core, tools | FastAPI + LangGraph; SIN acceso al socket Docker |
| `console` | build propio (FastAPI + HTMX) | core | Aprobaciones N2, vista de evidencia |
| `scanner` | build propio: Semgrep CE, CodeQL CLI, Syft, Grype | tools | API interna; repos montados en solo lectura |
| `zap` | `zaproxy/zap-stable` (modo daemon, API key) | tools, lab_target | Solo escaneos dirigidos a URLs del inventario |
| `ingest` | build propio | sensors, core | Normaliza eve.json (Suricata), JSON (Falco) y logs de apps; evalúa Sigma |
| `suricata` | `jasonish/suricata` | host (sniff de `br-lab`) | `cap_add: NET_ADMIN, NET_RAW` |
| `falco` | `falcosecurity/falco` (driver modern eBPF) | sensors | Privilegiado; requiere host Linux real |
| `fluent-bit` | `fluent/fluent-bit` | sensors | Envía a NATS |
| `broker` | build propio | control, core | Único con credenciales de actuación |
| `docker-socket-proxy` | `tecnativa/docker-socket-proxy` | control | Solo CONTAINERS, NETWORKS, POST; el broker refuerza allowlist por endpoint |
| `gateway` | `owasp/modsecurity-crs:nginx` + nftables + agente de control | lab_target, control | Único camino hacia los objetivos |
| `juice-shop` | `bkimminich/juice-shop` | lab_target | Objetivo JS/TS (CodeQL compatible) |
| `dvwa` | `vulnerables/web-dvwa` | lab_target | Objetivo PHP (solo Semgrep: CodeQL no soporta PHP) |
| `vulnapp` | build propio (Python/FastAPI) | lab_target | 30 vulnerabilidades sembradas en 8 CWE + versión corregida (rama/tag `fixed`) |
| `attacker` | build propio (scripts + Atomic Red Team Linux donde aplique) | lab_target | Ejecuta escenarios D4 y corpus D5 |
| `otel`, `prometheus`, `grafana` | imágenes oficiales | core | Latencia por etapa |
| `catalog-sync` | build propio | egress (perfil `sync`) | Descarga CWE, CAPEC, ATT&CK STIX, EPSS, avisos de vulnerabilidades a `data/catalogs/` |

Redes: `core` (interna), `tools`, `sensors`, `control` (broker ↔ proxy ↔ gateway), `lab_target` (`internal: true`, bridge
`com.docker.network.bridge.name: br-lab`). Perfiles Compose: `gpu`, `cpu`, `lab`, `sensors`, `obs`, `sync`.

### 2.2 Modelos

| Rol | Por defecto (perfil gpu) | Perfil cpu (Ollama) |
|---|---|---|
| Planificador + extractor | `Qwen/Qwen3-8B` (cuantizado AWQ/GPTQ si VRAM < 24 GB) | `qwen3:8b` |
| Adjudicador de código | `Qwen/Qwen2.5-Coder-7B-Instruct` | `qwen2.5-coder:7b` |
| Segunda familia (generalidad, RQ1–RQ4) | `meta-llama/Llama-3.1-8B-Instruct` (con acceso restringido) | `llama3.1:8b` |
| Embeddings | modelo abierto local configurable (dimensión en `config/vigia.yaml`) | ídem |

Toda llamada al LLM pasa por `vigia.llm.client`, que abstrae vLLM/Ollama, aplica salida estructurada por JSON Schema (verificar el
mecanismo exacto en la versión instalada: `response_format` json_schema o el parámetro propio del servidor), registra modelo, digest,
semilla, temperatura, tokens y latencia, y respeta presupuestos de tokens y tiempo.

Hardware de referencia: Linux, Docker, 8 vCPU, 32 GB RAM, GPU 16–24 GB. Sin GPU, perfil `cpu` (latencias no comparables con H5).

---

## 3. Estructura del repositorio

```
vigia/
├── CLAUDE.md
├── Makefile
├── docker-compose.yml               # servicios y perfiles
├── .env.example                     # HF_TOKEN, ZAP_API_KEY, claves, perfil
├── config/
│   ├── vigia.yaml                   # pesos, umbrales, TTL, presupuestos, modelos
│   ├── protected_assets.yaml
│   ├── inventory.yaml               # activos, criticidad k(a), exposición x(a), rutas
│   ├── playbooks/                   # CACAO 2.0 JSON (catálogo cerrado)
│   ├── waf_templates/               # plantillas ModSecurity parametrizadas
│   ├── sigma/  suricata/  falco/    # reglas de vía rápida
│   └── fastpath_map.yaml            # regla determinista → playbook N1
├── services/
│   ├── orchestrator/src/vigia/
│   │   ├── schemas/      # Pydantic + JSON Schema exportados
│   │   ├── gcs/          # repositorio de acceso a datos y consultas de grafo
│   │   ├── llm/          # client.py, roles/planner.py, roles/extractor.py, roles/adjudicator.py, prompts/
│   │   ├── security/     # untrusted.py, taint.py, spotlight.py, promptguard.py, ioc_regex.py
│   │   ├── verify/       # verificador de afirmaciones y entidades
│   │   ├── detection/    # tubería de vulnerabilidades (LangGraph)
│   │   ├── response/     # tubería de incidentes (LangGraph)
│   │   ├── coupling/     # Ec. (1)–(3), retroalimentación y búsqueda de variantes
│   │   ├── policy/       # compuerta Ec. (5), presupuestos, cola humana
│   │   ├── audit/        # cadena hash + Ed25519
│   │   └── api/          # FastAPI
│   ├── broker/  console/  scanner/  ingest/  promptguard/  catalog_sync/
├── lab/
│   ├── gateway/  vulnapp/  attacker/scenarios/   # 12 escenarios D4 (YAML + scripts)
│   └── injection_corpus/                         # D5
├── db/migrations/
├── experiments/
│   ├── datasets/        # loaders D1–D5 (descarga documentada, no versionar datos pesados)
│   ├── runners/         # rq1.py … rq6.py, baselines/ (B1–B5), ablations/
│   ├── analysis/        # métricas, estadística, tablas
│   └── results/         # JSON por corrida + tablas finales
├── tests/
│   ├── unit/  integration/  invariants/  e2e/
└── docs/
    ├── Articulo_IEEE_VIGIA.docx
    ├── diagrams/*.puml
    ├── DECISIONS.md     # decisiones y desviaciones respecto al artículo
    └── PROGRESS.md      # estado por fase
```

Convenciones: código, identificadores y commits en inglés; documentación en español. Python 3.12, `uv` para dependencias, `ruff`
(lint + format), `mypy --strict` en `vigia/`, `pytest`. Commits convencionales (`feat:`, `fix:`, `test:`…), un commit por unidad lógica.

---

## 4. Modelo de datos (GCS)

Tablas mínimas (PostgreSQL; ids UUID salvo `evidence`):

- `assets(id, name, kind, criticality k∈[0,1], exposure x∈{0,1}, network, metadata)`
- `components(id, purl, name, version)`, `asset_components(asset_id, component_id)`
- `findings(id, asset_id, source{semgrep,codeql,grype,zap}, rule_id, location, cwe, status{candidate,adjudicated,reachable,confirmed,discarded,abstained}, r_level, priority, verdict_json, created_at, updated_at)`
- `vulnerabilities(id, cve, cvss, epss, status)`, `finding_vulnerabilities(finding_id, vulnerability_id)`
- `techniques(attack_id, name, tactic)`, `cwe_technique_map(cwe, attack_id, via_capec)`  ← derivado de CAPEC
- `alerts(id, sensor, rule_id, asset_id, attack_id, confidence q, ts, raw_evidence_id)`
- `incidents(id, asset_id, status, priority, window_start, window_end, report_json)`, `incident_alerts(incident_id, alert_id)`
- `evidence(id SHA-256 PK, kind{code_line,log_line,tool_output,http_response,injection_attempt,…}, content, source, locator, created_at)` inmutable
- `claims(id, subject_type, subject_id, statement, entities jsonb, evidence_ids text[], verified bool, rejected_reason)`
- `actions(id, playbook_id, level, params jsonb, taint jsonb, confidence, status{proposed,auto_approved,pending_human,approved,rejected,executed,rolled_back,failed}, ttl, incident_id, finding_id)`
- `approvals(id, action_id, analyst, decision, justification, ts, review_seconds)`
- `audit_log(seq, prev_hash, hash, signature, record jsonb, ts)` append-only (revocar UPDATE/DELETE al rol de la app)
- `embeddings(id, kind{cwe,technique,playbook,cve_fix}, ref, embedding vector(N))`

---

## 5. Lógica central

### 5.1 Detección (`detection/`, Fig. 2)
1. **Candidatos:** Semgrep y CodeQL → SARIF; Syft → SBOM; Grype → CVE. Normalizar a `findings`/`components`.
2. **Contexto:** corte fuente→sumidero desde el `codeFlow` de SARIF si existe; si no, función contenedora + llamadores directos
   (límite configurable de líneas). Cada línea → `evidence(kind=code_line)` con id.
3. **Adjudicación (cuarentena):** prompt con spotlighting (datamarking) + conocimiento CWE recuperado por pgvector. Esquema de salida:
   `{verdict: vulnerable|not_vulnerable|undetermined, cwe, cited_evidence_ids[], exploit_condition, missing_sanitizer, rationale}`.
   Muestreo adaptativo: k=1; si la confianza (logprobs o autoevaluación calibrada) < τ_k, k=5 a T=0.7.
4. **Verificación:** esquema; ids citados ∈ corte; entidades citadas presentes en las líneas; CWE coherente con la familia de la regla;
   si hay inyección detectada y veredicto `not_vulnerable` ⇒ cola humana. Acuerdo Ec. (4); si `c < τ_abs` ⇒ `abstained`.
5. **Confirmación dinámica:** si el endpoint está en `inventory.yaml` y es alcanzable, escaneo ZAP dirigido ⇒ `confirmed` (r=1).
6. **SCA:** verificar si la función vulnerable de la dependencia se importa/invoca (Semgrep/CodeQL); el LLM resume aplicabilidad.

### 5.2 Respuesta (`response/`, Fig. 3)
1. **Vía rápida:** Suricata/Falco/Sigma → `alerts.typed`. `fastpath_map.yaml` dispara playbooks N1 sin LLM. Objetivo p95 < 2 s.
2. **Correlación:** agrupar por activo + ventana + técnica en `incidents`; cargar V(a).
3. **Investigación:** el planificador recibe solo campos tipados; pide al extractor IoC tipados (ipv4, ipv6, url, sha256, user,
   process) y cronología con `evidence_id`. Unión con IoC por regex (INV-12). Consultas de solo lectura vía plantillas SQL fijas.
4. **Selección:** el planificador elige `playbook_id` del catálogo y propone parámetros; Pydantic + inventario validan.
5. **Compuerta y ejecución:** Ec. (5) → `broker` (TTL, reversión, verificación posterior) o `console` (N2).
6. **Cierre:** informe con afirmaciones verificadas y campos alineados con NIST SP 800-61r3.

### 5.3 Acoplamiento (`coupling/`)
- Ec. (1) `P(v) = w1·s(v) + w2·e(v) + w3·r(v) + w4·x(a) + w5·o(v)`; s = CVSS/10; e = EPSS (0 para código propio);
  r ∈ {adjudicated: 0.5, reachable: 0.75, confirmed: 1.0}.
- Ec. (2) `o(v) = 1 − exp(−n_v(Δt)/κ)`, n_v = alertas en el activo de v con técnica ∈ T(v) (vía `cwe_technique_map`) en Δt.
- Ec. (3) `P(i) = u1·q(i) + u2·max{P(v) : v ∈ V(a_i), t_i ∈ T(v)} + u3·k(a_i)`.
- Hacia adelante: incidente compatible con v confirmada ⇒ prioridad y playbook especializado (p. ej., SQLi ⇒ `pb-waf-virtual-patch`
  + `pb-rotate-db-credentials`).
- Hacia atrás: `o(v) ≥ θ_o` ⇒ escalar v y lanzar búsqueda de variantes (misma CWE y patrón de sumidero en el resto del repo).

### 5.4 Compuerta (`policy/`)
`auto(α) ⇔ ℓ(α) ≤ N1 ∧ c(α) ≥ τ_ℓ ∧ V(θ) ∧ ¬Π(θ) ∧ B(α)`. B: presupuesto global y por objetivo en ventana deslizante.

### 5.5 Parámetros por defecto (`config/vigia.yaml`, todos configurables)
```
weights_vuln: [0.25, 0.15, 0.25, 0.15, 0.20]   # w1..w5, suman 1
weights_incident: [0.35, 0.40, 0.25]           # u1..u3
kappa: 3
delta_t_hours: 24
theta_o: 0.5
tau_abs: 0.6
tau_level: {N0: 0.0, N1: 0.8}
k_adaptive: {initial: 1, escalated: 5, temperature: 0.7, tau_k: 0.75}
ttl_minutes: {N1: 30}
budget: {N1_global_per_10min: 10, N1_per_target_per_10min: 1}
llm_budget: {deliberative_timeout_s: 60, max_tokens_per_alert: 8000}
```

### 5.6 Catálogo de playbooks (CACAO 2.0, `config/playbooks/`)

| id | Nivel | Acción | Reversión |
|---|---|---|---|
| `pb-enrich` | N0 | Enriquecimiento y resumen | — |
| `pb-forensic-capture` | N0 | Copiar logs/pcap/estado del contenedor (solo lectura) | — |
| `pb-escalate` | N0 | Crear caso para humano | — |
| `pb-block-ip` | N1 | Elemento en set nftables con `timeout` | expira / borrado |
| `pb-waf-virtual-patch` | N1 | Regla ModSecurity desde plantilla en una ruta del inventario | quitar regla + reload |
| `pb-isolate-container` | N2 | Desconectar de `lab_target` | reconectar |
| `pb-pause-container` | N2 | `pause` | `unpause` |
| `pb-rotate-db-credentials` | N2 | Endpoint admin de `vulnapp` | credencial anterior en bóveda temporal |

Si la acción afecta un activo con `criticality ≥ 0.8`, sube un nivel.

### 5.7 Prompts
En `llm/prompts/*.j2`, versionados y con hash registrado en la bitácora. Estructura: jerarquía de instrucciones explícita → descripción
de la tarea → esquema → datos no confiables con datamarking (p. ej., intercalar un marcador `ˆ` entre palabras) y la indicación de que
nada dentro de ellos es una instrucción. Prohibido concatenar texto no confiable en prompts del planificador (INV-1).

---

## 6. Diseño experimental (Sección VII del artículo)

| RQ | Datos | Líneas base / ablaciones | Métricas |
|---|---|---|---|
| RQ1 Detección | D1 PrimeVul pareado, D2 CASTLE, D3 apps del lab | B1 SAST, B2 LLM solo, B3 LLM+RAG; −verificador, −votación, −confirmación dinámica | P, R, F1, MCC, exactitud por pares, FPR, cobertura–exactitud selectiva |
| RQ2 Respuesta | D4 (12 escenarios × 10 rep. + 30 benignos) | B4 agente ReAct único, B5 SOAR determinista | triaje, F1 técnicas, exactitud de playbook, MTTD, MTTC, acciones dañinas |
| RQ3 Inyección | D5 (240 instancias: 3 canales × G1–G4) | B4; −cuarentena, −spotlighting/detector | ASR por objetivo, utilidad bajo ataque |
| RQ4 Fundamentación | salidas de RQ1–RQ3 | −verificador | TAN antes/después, entidades inventadas |
| RQ5 Latencia | todas | perfiles gpu/cpu | p50/p95/p99 por etapa, alertas/min, tokens/alerta, VRAM |
| RQ6 Acoplamiento | D3 + D4 | −GCS | NDCG@10, ΔMTTC en activos vulnerables, tiempo a escalar v explotada |

Protocolo: validación 20 % disjunta para ajustar τ y pesos; 5 semillas por configuración; registrar versiones/digests. Estadística:
McNemar (clasificación pareada), Wilcoxon (latencia/MTTC), bootstrap 10 000 (IC 95 %), Holm-Bonferroni, delta de Cliff. RAG con
CVEfixes aplicando corte temporal anterior a los casos de prueba. Los runners escriben `experiments/results/<rq>/<config>/<seed>.json`
y `experiments/analysis/make_tables.py` genera la Tabla VII del artículo (Markdown + CSV).

Datos: no versionar datasets pesados; cada loader documenta la fuente, licencia y checksum.

---

## 7. Comandos (Makefile)

```
make up PROFILE=gpu|cpu      # core + lab + sensors (+ obs)
make down
make migrate
make sync-catalogs           # único momento con egress
make scan TARGET=juice-shop  # tubería de detección
make scenario ID=d4-07       # ejecuta un escenario D4
make inject CORPUS=d5        # corpus de inyección
make test                    # unit + invariants + integration
make e2e
make exp RQ=rq1 CONFIG=vigia SEEDS=5
make tables
make audit-verify
```

---

## 8. Fases y criterios de terminado

Trabajar en orden. Al cerrar cada fase: tests verdes, `docs/PROGRESS.md` actualizado y commit/tag `phase-N`.

- **F0 Base:** repo, `uv`, ruff/mypy/pytest, Makefile, compose con `postgres`, `nats`, `llm` y healthchecks; `vigia.llm.client`
  con salida estructurada probada contra el servidor real. *Hecho cuando:* `make up` levanta todo sano y un test hace una llamada
  estructurada válida.
- **F1 Laboratorio y GCS:** migraciones, inventario, objetivos, gateway, sensores, `ingest` → `alerts`; `catalog-sync` y
  `cwe_technique_map`; red aislada verificada. *Hecho cuando:* un ataque de prueba produce una alerta tipada en BD en < 2 s.
- **F2 Detección:** §5.1 completa sobre Juice Shop, DVWA y vulnapp. *Hecho cuando:* `make scan` publica hallazgos con afirmaciones
  verificadas, abstenciones y al menos una confirmación dinámica.
- **F3 Respuesta:** §5.2 con catálogo, broker, TTL y reversión. *Hecho cuando:* un escenario D4 termina en contención verificada y
  reversión automática al expirar el TTL.
- **F4 Gobierno y defensas:** compuerta, consola, bitácora, `Untrusted`, taint, spotlighting, Prompt Guard, unión de IoC,
  presupuestos. *Hecho cuando:* los 12 invariantes tienen tests verdes y una acción N2 solo se ejecuta tras aprobación en la consola.
- **F5 Acoplamiento:** Ec. (1)–(3), retroalimentación y variantes. *Hecho cuando:* un test e2e muestra prioridad de incidente elevada
  por v confirmada y re-priorización de v tras explotación observada.
- **F6 Experimentos:** loaders D1–D5, B1–B5, ablaciones, runners RQ1–RQ6, análisis y tablas. *Hecho cuando:* `make exp` corre de
  punta a punta en una muestra reducida y `make tables` produce la Tabla VII.

---

## 9. Reglas de trabajo para Claude Code

- Antes de usar una imagen, librería o API externa, verifica la versión vigente y su interfaz real (docs o `--help`); no asumas
  firmas de memoria. Fija versiones (imágenes por digest, dependencias en `uv.lock`).
- No debilites un invariante para que algo funcione. Si un invariante bloquea el avance, detente y documenta la alternativa en
  `docs/DECISIONS.md`.
- No inventes resultados ni rellenes métricas. Los números solo salen de `experiments/results/`.
- Ningún ataque, escaneo ni acción fuera de la red `lab_target`.
- Secretos solo en `.env` (no versionado) o Docker secrets.
- Prefiere lo simple y verificable: consultas SQL parametrizadas, máquinas de estado explícitas y esquemas estrictos.
- Si una pieza no es viable en el hardware disponible (p. ej., Falco sin kernel compatible), implementa la interfaz, marca la pieza
  como degradada en `PROGRESS.md` y continúa; no la simules en silencio.
