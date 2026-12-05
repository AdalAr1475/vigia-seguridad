# Estado por fase

Leyenda: ✅ hecho y verificado · 🟡 en curso · ⚠️ degradado (interfaz implementada, pieza no operativa en este hardware) ·
⏳ pendiente · 🔬 implementado pero no verificado en este equipo.

Hardware de este equipo y decisiones: ver `docs/DECISIONS.md`.

| Fase | Estado | Tag |
|---|---|---|
| F0 Base | ✅ | `phase-0` |
| F1 Laboratorio y GCS | ⏳ | — |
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
| Modelo de segunda familia `llama3.1:8b` | 🟡 | descarga reintentada (fallo transitorio de DNS del CDN); solo se usa en F6 |

**Invariantes con tests desde F0** (capa disponible hoy; se completan en sus fases):
INV-2 (sin tools, esquema, rechazo; también contra el servidor real), INV-4 (estático: nadie salvo el proxy monta `docker.sock`),
INV-9 (estático + sondeo real: sin egress desde `core`; nube de Ollama desactivada), INV-10 (toda falla del LLM o de carga lanza).

**Mediciones de F0 (para contexto, no son resultados de RQ5):** carga en frío de `qwen3:8b` 77,8 s y de `qwen2.5-coder:7b` 182 s,
ambas con una descarga de modelos concurrente; inferencia en caliente ≈ 6–10 tokens/s.

**Hallazgos que cambian el diseño:** D-010 (precarga explícita fuera del presupuesto deliberativo), D-011 (Ollama no aplica
`pattern` en la decodificación guiada → valores cerrados como `enum`).

## Verificaciones adelantadas para F1
- **Falco 0.45.2, modern eBPF, en el kernel WSL2 6.18:** ✅ el driver carga y detecta (`Read sensitive file untrusted`, T1555).
  Matices: faltan los tracepoints `sys_enter_*` de open/openat/connect y se pierde la mitigación TOCTOU (Falco indica que la detección
  sigue funcionando); sin `docker.sock` los metadatos de contenedor salen `<NA>` (a propósito, INV-4); el healthcheck de postgres
  dispara la regla cada 5 s y necesita una excepción acotada.
