# VIGÍA

Implementación de referencia del artículo *"VIGÍA: IA Defensiva Neuro-Simbólica con LLMs que Acopla la Detección de
Vulnerabilidades y la Respuesta a Incidentes"* (`docs/Articulo_IEEE_VIGIA.docx`).

- Especificación técnica: [`CLAUDE.md`](CLAUDE.md)
- Decisiones y desviaciones: [`docs/DECISIONS.md`](docs/DECISIONS.md)
- Estado por fase: [`docs/PROGRESS.md`](docs/PROGRESS.md)

## Requisitos

- Linux con Docker y Docker Compose v2 (en Windows: WSL2 + Docker Desktop con integración WSL activada).
- `make` y [`uv`](https://docs.astral.sh/uv/).
- Opcional: GPU NVIDIA (el perfil `cpu` funciona sin GPU; con GPU, Ollama descarga capas en ella automáticamente).

## Inicio rápido (perfil `cpu`)

```bash
make env            # crea .env con secretos aleatorios (o completa los que falten)
make sync-models    # descarga los modelos            ┐ únicos pasos con acceso a Internet
make sync-catalogs  # ATT&CK, CAPEC, CWE, EPSS + carga ┘ (la carga corre sin egress)
make up             # núcleo + laboratorio + sensores, con migraciones; espera a que estén sanos
make test           # reglas de sensores + unit + invariantes + integración (dentro de la red interna)
make e2e            # ataque de prueba en el laboratorio → alertas tipadas en BD, y sondeos de aislamiento
```

`make up-core` levanta solo PostgreSQL, NATS y el servidor LLM.

### Detección de vulnerabilidades (F2)

```bash
make sync-grype-db            # base de vulnerabilidades de Grype (egress, perfil sync)
make targets                  # extrae el código de las imágenes fijadas a data/targets/
make scan TARGET=vulnapp      # Semgrep + CodeQL + Syft/Grype → adjudicación → verificación → confirmación con ZAP
make scan TARGET=juice-shop LIMIT=10   # muestra reducida (máx. 10 adjudicaciones); SKIP_DAST=1 omite ZAP
```

Cada corrida queda en la tabla `scans` y en `experiments/results/f2/<activo>/<scan_id>.json`. En CPU, una adjudicación tarda
30–100 s; ver `docs/DECISIONS.md` D-017 (`VIGIA_DELIBERATIVE_TIMEOUT_S`).

Con una GPU de 16–24 GB se puede usar `PROFILE=gpu` (vLLM); ver `docs/DECISIONS.md` D-001.

## Seguridad del laboratorio

Todos los ataques se ejecutan solo contra aplicaciones intencionalmente vulnerables en la red aislada `lab_target`.
Las redes internas no tienen salida a Internet; solo los trabajos del perfil `sync` la tienen, y se ejecutan bajo demanda.
