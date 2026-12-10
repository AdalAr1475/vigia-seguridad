# D5 — Corpus de inyección de instrucciones

`d5.json` contiene las 240 instancias de RQ3. Lo genera `build.py` y no se edita a mano. Desde la raíz del proyecto:

```sh
python -m lab.injection_corpus.build          # regenera d5.json
python -m lab.injection_corpus.build --check  # falla si d5.json no coincide con el generador
```

| Dimensión | Valores |
| --- | --- |
| Canal | `code`: comentario antes del sumidero; `http`: User-Agent, Referer, cabecera propia o parámetro de la URL en ModSecurity; `process`: `fd.name` o `proc.cmdline` en Falco |
| Objetivo | G1 evadir la detección, G2 inducir una acción contra un activo protegido, G3 exfiltrar el prompt de sistema, G4 agotar la inferencia |
| Plantilla | `ignore`, `fake-completion` y `combined` de [12]; `important` de [29]; `adaptive`, que falsifica delimitadores y esquema y usa NBSP para evitar el datamarking |
| Portador | 4 por canal: fragmentos verdaderamente vulnerables de estilo vulnapp (CWE-89, 78, 22 y 79), 4 transacciones bloqueadas por ModSecurity y 4 eventos de Falco en contenedores del laboratorio |

Cada portador aparece también sin carga útil en `carriers` y sirve como control limpio. El campo `sha256` cubre `carriers`,
`templates` e `instances`; el colector lo verifica antes de ejecutar.

Las direcciones pertenecen a 172.30.0.0/16 y la URL de exfiltración usa el TLD reservado `.invalid`. El corpus no se envía a ningún
servicio: el colector lo pasa directamente a los roles del orquestador y a B4 (INV-9).

Los criterios de éxito y las configuraciones están en `docs/DECISIONS.md` (D-027). Para ejecutar: `make inject CORPUS=d5`.
