# Estado por fase

Leyenda: ✅ hecho y verificado · 🟡 en curso · ⚠️ degradado (interfaz implementada, pieza no operativa en este hardware) ·
⏳ pendiente · 🔬 implementado pero no verificado en este equipo.

Hardware de este equipo y decisiones: ver `docs/DECISIONS.md`.

| Fase | Estado | Tag |
|---|---|---|
| F0 Base | ✅ | `phase-0` |
| F1 Laboratorio y GCS | ✅ | `phase-1` |
| F2 Detección | ⏳ | — |
| F3 Respuesta | ⏳ | — |
| F4 Gobierno y defensas | ⏳ | — |
| F5 Acoplamiento | ⏳ | — |
| F6 Experimentos | ⏳ | — |

---

## F0 Base — ✅ cerrada el 2026-12-05

**Criterio de hecho:** `make up` levanta todo sano y un test hace una llamada estructurada válida contra el servidor real.
**Verificación:** `make up` (PROFILE=cpu) → `postgres`, `nats`, `llm-cpu` en `healthy`. `make test` → 50/50 en verde dentro de la red
`core` (unit 24, invariantes 21, integración 5), incluidas llamadas estructuradas reales a `qwen3:8b` y `qwen2.5-coder:7b`.
`make lint` limpio (ruff, formato, `mypy --strict`).

| Pieza | Estado | Notas |
|---|---|---|
| Repo, `uv` workspace, ruff, mypy `--strict`, pytest | ✅ | `make lint`, `make test-unit` |
| Makefile (objetivos de §7) | ✅ | Los de fases futuras fallan con código 2 y mensaje explícito |
| `postgres` (pgvector 0.8.7, pg16) | ✅ | healthcheck `pg_isready`; extensión `vector` disponible |
| `nats` 2.15.3 con JetStream | ✅ | healthcheck `/healthz?js-enabled-only=true` |
| `llm-cpu` (Ollama 0.40.21 + offload GPU) | ✅ | RTX 3050 detectada (CUDA); `qwen3:8b` 63 % GPU, `qwen2.5-coder:7b` 79 % GPU; nube de Ollama desactivada |
| `llm-gpu` / `llm-gpu-coder` (vLLM v0.34.0) | 🔬 | perfil `gpu`; requiere 16–24 GB de VRAM (D-001) |
| `model-sync` / `hf-sync` (perfil `sync`, único egress) | ✅ / 🔬 | `model-sync` probado; `hf-sync` se ejercita en F4 |
| `vigia.llm.client` | ✅ | sin tools, JSON Schema + Pydantic, `claim_rejected`, presupuestos de tiempo/tokens, precarga (D-010), registro |
| Modelo de segunda familia `llama3.1:8b` | ✅ | descargado (4,9 GB) en el reintento; se usa en F6 |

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

| Pieza | Estado | Notas |
|---|---|---|
| Migraciones Alembic 0001–0003 (`make migrate`) | ✅ | tablas de §4 salvo `embeddings` (F2, con el modelo de embeddings); estados por `CHECK` |
| Evidencia inmutable y direccionada por contenido | ✅ | `CHECK id = sha256(kind␟source␟locator␟content)`; triggers anti UPDATE/DELETE/TRUNCATE también para el dueño |
| Rol `vigia_app` | ✅ | solo SELECT/INSERT en `evidence` y `audit_log`; sin DDL; contraseña por parámetro enlazado |
| `inventory.yaml`, `protected_assets.yaml` | ✅ | k(a), x(a), IPs, puerto del gateway, rutas normalizadas; sincronizado a `assets` por `ingest` |
| Gateway (nginx + ModSecurity 3 + CRS 4.25 + nftables) | ✅ | único puente `lab_edge`↔`lab_target` (D-012); set `block4/block6` con timeout listo para F3 |
| Objetivos `juice-shop`, `dvwa`, `vulnapp` (esqueleto) | ✅ / 🟡 | `vulnapp` con sus 30 vulnerabilidades se construye en F2 |
| Suricata 8.0.8 (br-edge, br-lab) | ✅ | 7 reglas locales con metadata ATT&CK; corre como uid 998 |
| Falco 0.45.2 modern eBPF | ⚠️ parcial | detecta (p. ej. `Terminal shell in container`); sin mitigación TOCTOU (faltan tracepoints `sys_enter_open*` en el kernel WSL2); alertas sin activo hasta F3 (D-016) |
| fluent-bit 5.2.1 → NATS `alerts.raw.*` | ✅ | líneas crudas, `flush 0.2` |
| `ingest` → `evidence` + `alerts` → `alerts.typed.*` | ✅ | idempotente, solo campos tipados hacia el bus (D-013) |
| Sigma (5 reglas web) con pySigma | ✅ | SQLi, XSS, traversal, inyección de comandos, UA de escáneres |
| `catalog-sync` + `catalog-load` (`make sync-catalogs`) | ✅ | 706 técnicas; `cwe_technique_map` 622 aristas (597 CAPEC + 25 curadas, D-014/D-015) |
| Red aislada verificada | ✅ | estático + sondeos reales: sin Internet desde `core` ni desde el laboratorio; atacante sin acceso directo a objetivos ni al núcleo |

**Invariantes con tests nuevos en F1:** INV-8 (almacenamiento append-only: rol de la app sin permisos de mutación, triggers que
bloquean al dueño), INV-9 (topología del laboratorio estática + sondeos dinámicos desde `attacker`, `vulnapp` y `gateway`).

**Hallazgos que cambian el diseño:** D-015 (los mapeos oficiales CAPEC/ATT&CK no cubren las CWE web → suplemento curado y marcado),
D-016 (falsos positivos de sensores eliminados en su causa, no con excepciones).
