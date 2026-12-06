# Decisiones y desviaciones respecto al artículo

Formato: cada decisión tiene id, fecha, contexto, decisión, consecuencias y, si aplica, qué parte del artículo afecta.
`CLAUDE.md` manda sobre el artículo; lo que no está en `CLAUDE.md` se decide aquí.

---

## Entorno de desarrollo y evaluación (medido el 2026-12-05)

| Elemento | Valor medido | Referencia (`CLAUDE.md` §2.2 / artículo §VI) |
|---|---|---|
| SO anfitrión | Windows 11 Home 10.0.26300 | Linux |
| Kernel Linux (WSL2) | 6.18.58.1-microsoft-standard-WSL2; `CONFIG_DEBUG_INFO_BTF=y`, `/sys/kernel/btf/vmlinux` presente, `CONFIG_NF_TABLES=y` | Linux real |
| Docker | Docker Desktop 4.97.0, Engine 29.9.2, Compose v5.6.1, runtime `nvidia` disponible | Docker |
| CPU | AMD Ryzen 7 7445HS, 6 núcleos / 12 hilos (10 asignados a WSL2) | 8 vCPU |
| RAM | 15,2 GB físicos; 11 GB asignados a WSL2 + 16 GB swap (`.wslconfig`) | 32 GB |
| GPU | NVIDIA RTX 3050 Laptop, 6 GB VRAM, driver 610.91 (CUDA 13.3), visible dentro de contenedores | 16–24 GB |
| HF_TOKEN | no disponible | requerido para Prompt Guard 2 y Llama 3.1 (HF) |

---

## D-001 Perfil LLM `cpu` (Ollama con offload a GPU) — 2026-12-05
**Contexto.** 6 GB de VRAM no alojan Qwen3-8B en vLLM con caché KV útil; el artículo usa modelos de 7–8B.
**Decisión.** El perfil por defecto de este equipo es `cpu`: Ollama 0.40.21 con los mismos modelos del artículo cuantizados en Q4
(`qwen3:8b`, `qwen2.5-coder:7b`, `llama3.1:8b`), offload a la GPU cuando existe y `OLLAMA_MAX_LOADED_MODELS=1` (un modelo en
VRAM a la vez). El perfil `gpu` (vLLM v0.34.0 con `Qwen/Qwen3-8B-AWQ` y `Qwen/Qwen2.5-Coder-7B-Instruct-AWQ`) se implementa
completo pero queda **no verificado** en este hardware.
**Consecuencias.** Las latencias (RQ5) se reportan con el hardware real y **no** se comparan con H5, que está definida sobre el
hardware de referencia. El intercambio de modelos en VRAM añade latencia cuando se alternan planificador y adjudicador.
Se descartó la nube: R7 exige ejecución local y un LLM remoto requeriría egress del núcleo (rompe INV-9).

## D-002 Runtime: Docker Desktop + WSL2 Ubuntu 24.04 — 2026-12-05
**Decisión.** Docker Desktop (backend WSL2) con integración en la distro `Ubuntu-24.04`. `make`, `uv` y `bash` se ejecutan en
Ubuntu. El repo permanece en el disco de Windows y se usa desde Ubuntu vía `/mnt/c/...`; el entorno virtual de uv vive en el
disco Linux (`UV_PROJECT_ENVIRONMENT=~/.venvs/vigia`) para evitar la lentitud de NTFS. Los datos de servicios usan volúmenes Docker.
**Consecuencias.** Bajo Docker Desktop, `network_mode: host` es la red de la VM de Docker (donde existe `br-lab`); se verifica en F1.
`.gitattributes` fuerza `eol=lf` porque git en Windows tiene `core.autocrlf=true`.

## D-003 Detector de inyección: `protectai/deberta-v3-base-prompt-injection-v2` — 2026-12-05
**Contexto.** `meta-llama/Llama-Prompt-Guard-2-86M` es un modelo con acceso restringido y no hay `HF_TOKEN`.
**Decisión (del usuario).** Usar `protectai/deberta-v3-base-prompt-injection-v2` (Apache-2.0, sin acceso restringido) detrás de una
interfaz `PromptInjectionDetector` intercambiable. El servicio conserva el nombre `promptguard`; con `HF_TOKEN` y la licencia
aceptada se puede volver a Prompt Guard 2 cambiando solo la configuración.
**Desvío del artículo.** §V.A.4 y Tabla V citan Prompt Guard 2. INV-11 no cambia: la detección sigue siendo una señal, nunca un filtro.

## D-004 Descarga de pesos con egress controlado (`model-sync`) — 2026-12-05
**Contexto.** INV-9 prohíbe salida a Internet salvo el job `catalog-sync` (perfil `sync`). Los pesos de los modelos también deben
descargarse.
**Decisión.** Un job `model-sync` en el perfil `sync`, en la red `egress`, descarga los modelos a volúmenes compartidos
(`ollama_models`, `hf_models`). En operación, `llm` y `promptguard` solo están en `core` (`internal: true`). `make sync-models`
y `make sync-catalogs` son los únicos momentos con egress.

## D-005 Memoria: perfiles por etapas — 2026-12-05
**Contexto.** 16 GB de RAM física (11 GB para WSL2).
**Decisión.** No se levanta todo a la vez: respuesta = `core + lab + sensors`; detección = `core + tools`. CodeQL se limita con
`--ram`. Ollama mantiene un solo modelo cargado.

## D-006 Artículo sin cambios hasta F6 — 2026-12-05
**Decisión.** El artículo no se edita durante F0–F5. En F6 se propondrán cambios de redacción en §VI y §VII para declarar el
hardware de evaluación y presentar el perfil `cpu` como evidencia de viabilidad en hardware común, sin ocultar el hardware ni
afirmar H5 fuera del hardware de referencia. Solo se aplican con aprobación del autor.

## D-007 Confianza sin logprobs en Ollama — 2026-12-05
**Contexto.** La API de Ollama 0.40.21 (`docs/api.md` en el tag) no documenta `logprobs`.
**Decisión.** En el perfil `cpu`, la confianza para el muestreo adaptativo (§5.1.3) sale de la autoevaluación calibrada en la
partición de validación; en el perfil `gpu` se pueden usar los logprobs de vLLM. Ambos caminos detrás de la misma interfaz.

## D-008 Pruebas de integración dentro de la red `core` — 2026-12-05
**Contexto.** `core` es `internal: true`; Docker no publica puertos de contenedores que solo están en redes internas.
**Decisión.** Las pruebas de integración corren en un contenedor `testrunner` (imagen del orquestador) unido a `core`. Los tests
unitarios también corren en el anfitrión con `uv`. Ningún servicio del núcleo publica puertos al anfitrión salvo la consola (F4).

## D-009 Llama 3.1 (segunda familia) — 2026-12-05
`meta-llama/Llama-3.1-8B-Instruct` en HF tiene `gated=manual`. En el perfil `cpu` se usa `llama3.1:8b` de la librería de Ollama
(misma licencia Llama 3.1, sin token). En el perfil `gpu` requiere `HF_TOKEN`; sin él, RQ1–RQ4 de generalidad solo corren en `cpu`.

## D-010 Precarga explícita de modelos fuera del presupuesto deliberativo — 2026-12-05
**Contexto (medido).** En este equipo, con `qwen3:8b` en Q4 (24/37 capas en GPU, 37 % CPU / 63 % GPU), la carga en frío del modelo
tardó 77,8 s mientras corría en paralelo una descarga de modelos; una llamada estructurada en caliente tardó 4,6–22 s
(≈ 6–8 tokens/s). Con 6 GB de VRAM solo cabe un modelo a la vez, así que alternar planificador (`qwen3:8b`) y adjudicador
(`qwen2.5-coder:7b`) fuerza recargas que por sí solas superan `deliberative_timeout_s = 60`.
**Decisión.** `LLMClient.ensure_loaded(role)` precarga el modelo (Ollama: `POST /api/generate` sin prompt, con `keep_alive`) con su
propio límite `llm.model_load_timeout_s = 300`; si falla o expira lanza `LLMModelLoadError` (INV-10: el caso va a la cola humana).
Las tuberías llaman a `ensure_loaded` al empezar cada etapa y agrupan el trabajo por rol para minimizar los cambios de modelo.
El presupuesto de 60 s se sigue aplicando a cada llamada deliberativa.
**Consecuencias.** La carga se registra aparte (`model_load`) y RQ5 la reporta separada de la latencia de inferencia, sin ocultarla.
Con el hardware de referencia (perfil `gpu`, dos servidores vLLM residentes) no hay recargas y `ensure_loaded` solo comprueba `/health`.

## D-011 Valores cerrados como `enum`; Pydantic es el validador final — 2026-12-05
**Observado.** Con Ollama 0.40.21 y `qwen2.5-coder:7b`, un campo `{"type":"string","pattern":"^CWE-\\d{1,4}$"}` devolvió
`"CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"`: la decodificación guiada no
aplica `pattern`. Sí respeta la estructura, los campos requeridos y los `enum`. Pydantic rechazó la salida (`claim_rejected`), como exige INV-2.
**Decisión.** En los esquemas que ve el LLM, todo valor de un conjunto cerrado (veredicto, CWE admisibles para la familia de la regla,
`playbook_id`, tipo de IoC) se declara como `enum`. Las restricciones que la gramática no garantiza (`pattern`, longitudes, formatos)
se mantienen en el modelo Pydantic, que es siempre el validador final. Un test de integración contra el servidor real comprueba que
una restricción no aplicada por el servidor nunca produce un objeto sin validar.

## D-012 Topología del laboratorio: `lab_edge` + `lab_target`, el gateway como único puente — 2026-12-05
**Contexto.** `CLAUDE.md` §2.1 define el gateway como "único camino hacia los objetivos", pero su tabla coloca `attacker` (y `zap`) en
`lab_target`, donde podrían hablar directo con los objetivos y saltarse WAF, nftables y la vía rápida.
**Decisión.** Dos segmentos internos: `lab_edge` (bridge `br-edge`, 172.30.10.0/24: `attacker` .100, `gateway` .10 y, en F2, `zap`) y
`lab_target` (bridge `br-lab`, 172.30.20.0/24: `gateway` .10, `juice-shop` .21, `dvwa` .22, `vulnapp` .23). Ambos `internal: true`.
El gateway publica un listener por objetivo (8081/8082/8083). Ningún servicio de laboratorio está en `core`.
**Consecuencias.** INV-9 se refuerza: tests estáticos (solo el gateway une ambos segmentos, el atacante solo está en `lab_edge`) y
sondeos dinámicos desde el laboratorio (sin Internet, sin acceso directo a objetivos, sin acceso al núcleo). Suricata sniffa ambos bridges.

## D-013 Ingesta: líneas crudas como evidencia, solo campos tipados hacia el bus — 2026-12-05
**Decisión.**
- `fluent-bit` hace *tail* sin parser: la línea cruda viaja en `log` y se guarda byte a byte como `evidence` (id = SHA-256 del contenido);
  `path:offset` es el localizador. `flush 0.2` para la vía rápida.
- `ingest` corre desde la imagen del orquestador (`python -m vigia.ingest`) pero como contenedor separado, con el rol restringido
  `vigia_app`, sin LLM ni credenciales de actuación. Confirma (`ack`) el mensaje solo tras el `COMMIT`; el índice `alerts_dedup` hace
  idempotente la re-entrega.
- `TypedAlert.fields` y `alerts.typed.*` solo llevan valores tipados: IPs validadas, enteros, enums cerrados, ids de reglas propias y
  rutas **del inventario** (una ruta fuera del inventario se descarta). URLs, cabeceras, payloads y líneas de comando quedan solo en
  `evidence` (base de INV-1 en F4).
- ModSecurity/CRS es un cuarto sensor (`alerts.sensor = modsecurity`), además de Suricata, Falco y Sigma: el WAF del gateway ya produce la
  señal más precisa para ataques web. Sigma se evalúa con el *matcher* de pySigma 2.4 sobre el access log del gateway.
- Una técnica que no existe en el catálogo nunca se inventa: la alerta se guarda con `attack_id = NULL` y la técnica en
  `fields.attack_id_unresolved`.
- Confianza `q` por sensor: CRS bloqueado 0,9 / no bloqueado 0,6; Suricata severidad 1→0,8, 2→0,6, 3→0,4; Sigma por `level`
  (high 0,7, medium 0,5…); Falco por prioridad (Critical 0,9, Warning 0,6…). Son valores iniciales; se ajustan en la partición de
  validación de F6.

## D-014 `catalog-sync` dividido en descarga (egress) y carga (core) — 2026-12-05
**Contexto.** INV-9 exige que los jobs del perfil `sync` estén solo en `egress` (test estático); por tanto no pueden escribir en PostgreSQL.
**Decisión.** `catalog-sync` (imagen mínima: stdlib + PyYAML) descarga ATT&CK Enterprise 20.1 (STIX), CAPEC 3.9, CWE 5.0 y EPSS a
`data/catalogs/` con `manifest.json` (url, versión, bytes, sha256); los tres primeros tienen sha256 fijado en `config/catalogs.yaml` y una
discrepancia aborta. EPSS es diario: se fija la fecha (`EPSS_DATE`) y queda en el manifiesto. `catalog-load` (red `core`, sin egress,
rol dueño) importa `techniques` y deriva `cwe_technique_map`. El XML descargado se parsea con `defusedxml`.

## D-015 Suplemento curado CAPEC → ATT&CK para CWE web — 2026-12-05
**Observado (datos reales).** Con CAPEC 3.9 + ATT&CK 20.1, la derivación oficial da 597 aristas CWE→técnica, pero **ninguna** para
CWE-89, CWE-79, CWE-78, CWE-22, CWE-918 ni CWE-502: T1190 no tiene ningún CAPEC asociado y ATT&CK 20.1 ya no publica referencias a CAPEC en
STIX. Con solo el mapa oficial, la Ec. (2) daría `o(v) = 0` precisamente para las vulnerabilidades del laboratorio.
**Decisión.** Mantener la derivación *a través de CAPEC* (CWE ← `Related_Weaknesses` de CAPEC) y añadir solo aristas CAPEC→técnica en
`config/capec_attack_supplement.yaml` (10 enlaces, cada uno con justificación; base: la descripción de T1190 remite al OWASP Top 10 y al
CWE Top 25). Cada arista lleva `source ∈ {capec, attack, curated}` (migración 0003); si una arista existe por vía oficial, gana la oficial.
Resultado: 622 aristas (597 `capec`, 25 `curated`).
**Consecuencias.** RQ6 debe reportar la contribución del suplemento (ablación `−curated`). No contradice el artículo (el mapa sigue
"derivado de CAPEC"), pero amplía su cobertura; se menciona en la propuesta de redacción de F6.

## D-016 Sensores: falsos positivos se eliminan en su causa; resolución de contenedores de Falco en F3 — 2026-12-05
- No se añaden excepciones a reglas de Falco. El healthcheck de postgres llama a `/usr/lib/postgresql/16/bin/pg_isready` (el wrapper
  perl de Debian, ejecutado como root, abría `/etc/shadow`). El healthcheck del gateway usa un listener solo de loopback (8090) sin
  WAF: el sondeo con `Host` numérico disparaba la regla CRS 920350 en cada intervalo.
- Sin `docker.sock` (INV-4), Falco no conoce nombres de contenedor: sus alertas guardan `container_id` y quedan sin activo hasta que el
  broker (F3), único con acceso de lectura al proxy del socket, publique el inventario id→activo.
- Suricata corre como usuario `suricata` (uid 998) con `NET_ADMIN`, `NET_RAW` y `SYS_NICE` efectivas; `SETUID/SETGID/SETPCAP/CHOWN/
  DAC_OVERRIDE` solo se usan al arrancar para soltar privilegios (libcap-ng). Las reglas se montan fuera de `/etc/suricata` porque el
  entrypoint de la imagen hace `chown -R` ahí.

## Versiones fijadas (F1)
| Pieza | Versión | Digest / revisión |
|---|---|---|
| `owasp/modsecurity-crs` | 4.25.2-nginx-lts (ModSecurity 3.0.17, CRS 4.25.2) | `sha256:39d4a4efbba75bcab738048b1a3c4bf6253f9bf69dda5b704c9ef91b16ec7962` |
| `bkimminich/juice-shop` | v20.5.0 | `sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09` |
| `vulnerables/web-dvwa` | latest | `sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` |
| `jasonish/suricata` | 8.0.8 | `sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3` |
| `falcosecurity/falco` | 0.45.2 | `sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e` |
| `fluent/fluent-bit` | 5.2.1 | `sha256:8db4e4fc1009fd6dabac7e6a3366ad006ca0c3a140ea938db79044d52964943d` |
| `tecnativa/docker-socket-proxy` | 3.4 (se usa en F3) | `sha256:027f9fa5ee70be5836eeaa10ce889d7a83f34a8db16a7f412818b92997e0beab` |
| Python | alembic 1.20.1, SQLAlchemy 2.1.10, pySigma 2.4.0, defusedxml 0.7.1, nats-py 2.17.0, psycopg 3.3.9 | `uv.lock` |
| Catálogos | ATT&CK Enterprise 20.1, CAPEC 3.9, CWE 5.0, EPSS diario (modelo v2026.06.15) | sha256 en `config/catalogs.yaml` |

Interfaces verificadas en F1: salida `nats` de fluent-bit 5.2.1 (`host`, `port`; subject = tag; carga = arreglo JSON de
`[timestamp, registro]`); `SigmaMatcher(collection).match(Event(timestamp, EventLogSource(category=...), data))` en pySigma 2.4.0;
`js.subscribe(..., durable=, manual_ack=True)` y `StreamConfig` en nats-py 2.17.0; múltiples `-i` (AF_PACKET) en Suricata 8.0.8.

## Versiones fijadas (F0)
| Pieza | Versión | Digest / revisión |
|---|---|---|
| `pgvector/pgvector` | 0.8.7-pg16-trixie | `sha256:c28c0b700f3f1b5eec14082b31ad6e7c8a566d14386323609c615315e7c0ffc8` |
| `nats` | 2.15.3-alpine | `sha256:558394a23dd3c36f2d3a64b51865fd09908010e80a542cea5e75c2af543ed62a` |
| `ollama/ollama` | 0.40.21 | `sha256:8079c3b9ed3c128e1eb2f5f59157f5ad895b7050eb8a9fcd4c06f496b282c3fd` |
| `vllm/vllm-openai` | v0.34.0 | `sha256:20fdb089454afbb324efa4110a2c025ff7b27cc1a086e07aa580b18df8ad1ce1` |
| `python` | 3.12.16-slim-trixie | `sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` |
| `ghcr.io/astral-sh/uv` | 0.13.13 | `sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af` |
| `Qwen/Qwen3-8B-AWQ` | HF | `4da05a8edb55c6046cce958586c33b61da07bb79` |
| `Qwen/Qwen2.5-Coder-7B-Instruct-AWQ` | HF | `8e8ed243bbe6f9a5aff549a0924562fc719b2b8a` |
| `protectai/deberta-v3-base-prompt-injection-v2` | HF | `90c9989b1a342275dd0d1a95aad283c04e075671` |

Interfaces verificadas en la documentación del tag fijado:
- Ollama `POST /api/chat`: `format` acepta un JSON Schema; `think: false` desactiva el razonamiento; `options.{temperature,seed,num_predict}`;
  la respuesta trae `message.content`, `prompt_eval_count`, `eval_count`, `total_duration`.
- vLLM `/v1/chat/completions`: `response_format={"type":"json_schema","json_schema":{"name","schema"}}`; `guided_json` fue eliminado en v0.12.
