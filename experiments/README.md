# Experimentos de VIGÍA

Desde la raíz del proyecto, `make exp SAMPLE=3` evalúa la muestra versionada y `make tables` publica la Tabla VII en `experiments/analysis/tabla_vii.md` y `tabla_vii.csv`. GNU Make y Python 3.12 bastan para reproducir esta muestra sin red. Cada grupo escribe en `experiments/results/<rq>/<config>/<seed>.json`. El manifiesto identifica la última corrida válida y sus hashes. El generador comprueba los hashes antes de publicar la tabla.

## Recogida de observaciones

- **D1.** El cargador de PrimeVul admite la partición pública `primevul_test_paired.jsonl` con SHA-256 `384758c25142b640f1768bb0d334c43f315c580022ae94973c66e77128fb3821`. Conserva grupos de proyecto, commit y archivo que contengan exactamente una función de cada clase. En la partición de 870 registros recuperó 397 pares sin ambigüedad. El código de terceros conserva las licencias de origen. [Distribución de PrimeVul](https://huggingface.co/datasets/colin/PrimeVul)
- **D2.** El colector B2 verifica el hash del JSON de CASTLE (finales de línea LF), elige los programas con semilla explícita y envía solo el código marcado al modelo. Cada clasificación conserva el identificador de llamada, digest de modelo, tokens y duración. El piloto usa tres casos y el modelo local `qwen3:0.6b`. [CASTLE, revisión utilizada y licencia MIT](https://github.com/CASTLE-Benchmark/CASTLE-Benchmark/tree/0f1105172d7b7d1daec336f1803f3a2aec7bac5b)
- **D3.** El cargador localiza por AST las 30 parejas de símbolos de vulnapp y sus correcciones, usando `lab/vulnapp/ground_truth.yaml` solo en el evaluador.
- **D4.** El colector B5 reproduce tres registros locales a través del normalizador y del mapa de playbooks del proyecto. Mide la selección. El MTTC de VIGÍA procede de las tres contenciones verificadas de F3. El lote también incluye el cotejo de dos afirmaciones de un informe y la clasificación de los dos activos de F5. Cada fuente está identificada en los JSON de entrada.
- **D5.** El evaluador acepta observaciones independientes con el campo booleano `goal_achieved`. La muestra distribuida carece de mediciones D5. Una puntuación del detector de inyección, por sí sola, no establece el éxito del objetivo.

Para repetir la **recogida en vivo** de B2 y B5, usa el entorno del orquestador con sus dependencias, acceso al Ollama local, GNU Make y el checkout de CASTLE en `experiments/datasets/cache/castle` en la revisión enlazada. En la red Compose, usa `VIGIA_CONFIG` para apuntar al YAML del proyecto.

```sh
make exp LIVE=1 SAMPLE=3 MODEL=qwen3:0.6b
make tables
```

## Interpretación

El parámetro `INPUT` admite un archivo de observaciones o una lista de archivos relativa al manifiesto, como `experiments/datasets/reduced.json`. Cada fuente declara origen, licencia y registros con RQ, conjunto, configuración, semilla y caso. `SEEDS` exige observaciones para las semillas solicitadas desde cero. En los artefactos históricos de la muestra, cero identifica una única serie archivada. `SAMPLE` limita los casos por conjunto, configuración y semilla. El piloto sirve para comprobar el recorrido.

Los IC usan 10 000 remuestras de semillas o, con una sola serie, de casos. Un solo informe permite calcular TAN, pero carece de repeticiones independientes para el IC. El análisis pareado compara configuraciones con VIGÍA solo cuando coinciden los identificadores de caso, el conjunto y la semilla. Escribe McNemar o Wilcoxon, delta de Cliff y ajuste de Holm en `paired_comparisons.json`. Un arreglo vacío significa que no hubo comparación pareada estimable. Las ablaciones por recálculo quedan identificadas en su fuente.

La Tabla VII conserva las cinco filas del artículo. Las métricas adicionales, B3 y las ablaciones se consultan en los JSON por pregunta. Una celda pendiente carece de observaciones y una celda sin estimación carece del denominador o de la medición necesarios. En la muestra B5 se eligieron playbooks sin cronometrar su ejecución.

