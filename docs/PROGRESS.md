# Estado por fase

Leyenda: ✅ hecho y verificado · 🟡 en curso · ⚠️ degradado (interfaz implementada, pieza no operativa en este hardware) ·
⏳ pendiente · 🔬 implementado pero no verificado en este equipo.

Hardware de este equipo y decisiones: ver `docs/DECISIONS.md`.

| Fase | Estado | Tag |
|---|---|---|
| F0 Base | 🟡 | — |
| F1 Laboratorio y GCS | ⏳ | — |
| F2 Detección | ⏳ | — |
| F3 Respuesta | ⏳ | — |
| F4 Gobierno y defensas | ⏳ | — |
| F5 Acoplamiento | ⏳ | — |
| F6 Experimentos | ⏳ | — |

---

## F0 Base

**Criterio de hecho:** `make up` levanta todo sano y un test hace una llamada estructurada válida contra el servidor real.

| Pieza | Estado | Notas |
|---|---|---|
| Repo, `uv` workspace, ruff, mypy `--strict`, pytest | ✅ | `make lint`, `make test-unit` |
| Makefile (objetivos de §7) | ✅ | Los de fases futuras fallan con código 2 y mensaje explícito |
| `postgres` (pgvector 0.8.7, pg16) | 🟡 | healthcheck `pg_isready` |
| `nats` 2.15.3 con JetStream | 🟡 | healthcheck `/healthz?js-enabled-only=true` |
| `llm-cpu` (Ollama 0.40.21 + offload GPU) | 🟡 | perfil `cpu`, perfil por defecto en este equipo (D-001) |
| `llm-gpu` / `llm-gpu-coder` (vLLM v0.34.0) | 🔬 | perfil `gpu`; requiere 16–24 GB de VRAM |
| `model-sync` / `hf-sync` (perfil `sync`, único egress) | 🟡 | D-004 |
| `vigia.llm.client` | 🟡 | sin tools, JSON Schema + Pydantic, `claim_rejected`, presupuestos, registro |
| Tests de invariantes iniciados | 🟡 | INV-2, INV-10 (capa cliente), INV-4 e INV-9 (parte estática + sondeo de egress) |
