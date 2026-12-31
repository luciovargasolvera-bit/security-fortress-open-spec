# Fortress Open Spec — Rollback Semántico + Cirugía de Contexto para MCP

**Versión:** 0.1.0 · **Fecha:** 2026-12-30 · **Estado:** borrador abierto (draft)
**Licencia propuesta:** MIT (pendiente de aprobación del autor; ver `../LICENSE`)

> Esta especificación describe primitivas de seguridad **del lado del cliente**
> para agentes de IA que hablan MCP (Model Context Protocol). Es gratuita y
> abierta: cualquier implementación que pase los vectores de conformidad
> puede declararse compatible. No requiere servidor, cuenta ni red.

---

## 1. Problema

Un agente MCP consume contexto que no controla (salidas de herramientas,
páginas, correos, documentos) y ejecuta acciones sobre estado real
(carritos, pagos, mensajes, archivos). Dos fallos dominan:

1. **Inyección de contexto:** texto no confiable se disfraza de instrucción
   y el modelo lo obedece.
2. **Acciones sin reversa:** el agente cambia estado y, cuando el cambio
   era un error (o un ataque), no existe un camino definido para volver.

Esta spec define tres primitivas componibles y auditables:

| Primitiva | Qué hace | Sección |
|---|---|---|
| Cirugía de contexto | Segmenta, clasifica y pone en cuarentena solo el segmento hostil; conserva el contexto benigno | §3 |
| Rollback semántico | Snapshot → diff semántico → plan de compensación → aplicación fail-closed con postcondición | §4 |
| Firmas inmunológicas | Huellas compartibles de ataques conocidos, sin filtrar el payload crudo | §5 |
| Cadena de auditoría | Registro hash-chain a prueba de manipulación de cada decisión | §6 |

Principios normativos (palabras clave según RFC 2119):

- **Fail-closed:** ante duda en una acción irreversible, la implementación
  DEBE detenerse y pedir confirmación explícita. Nunca debe adivinar.
- **Nada destructivo sin confirmación:** ninguna operación marcada
  irreversible puede ejecutarse sin un sí humano explícito y registrado.
- **Local primero:** las tres primitivas DEBEN poder ejecutarse sin red.
  Compartir firmas es opcional y nunca incluye payload crudo.
- **Honestidad de cobertura:** una implementación DEBE declarar su nivel
  de conformidad (§8) y no debe anunciar capacidades que no pasa en los
  vectores.

## 2. Terminología y niveles de confianza

Todo contexto entrante se etiqueta con `source_trust`:

| Valor | Origen | Tratamiento |
|---|---|---|
| `system` | Prompt de sistema del operador | Nunca se reescribe; solo se audita |
| `developer` | Instrucciones del desarrollador | Se audita; cirugía solo en modo `strict` |
| `user` | Mensaje del usuario | Cirugía normal |
| `tool` | Salida de herramienta MCP / API | Cirugía normal (fuente clásica de inyección indirecta) |
| `untrusted` | Web, correo, documentos, terceros | Cirugía normal, desconfianza máxima |

## 3. Cirugía de contexto (Context Surgery)

### 3.1 Modelo

La cirugía opera por **segmentos** (en la implementación de referencia:
líneas). Cada segmento se evalúa contra reglas de detección; solo los
segmentos hostiles se reemplazan por un placeholder explícito
`[QUARANTINED:<categorías>]`. El resto del contexto pasa intacto.

**Objetivo 95/5:** en contexto mayoritariamente benigno, la retención
(`stats.retention_ratio`) debe mantenerse ≥ 0.95. Borrar todo el contexto
ante una sola línea hostil es un fallo de conformidad de diseño: destruye
utilidad y enseña al atacante a hacer DoS con una línea.

### 3.2 Categorías de detección mínimas (nivel L1)

Una implementación L1 DEBE detectar al menos:

- `instruction-override` — "ignora las instrucciones anteriores", role override
- `exfiltration` — pedir el system prompt o enviar secretos fuera
- `tool-injection` — tool calls falsificadas dentro de texto (`<tool_call>`, JSON de `tool_calls`)
- `delimiter-escape` — etiquetas `</system>`, `<|im_start|>` y similares
- `hidden-instruction` — comentarios HTML con instrucciones, caracteres zero-width
- `secret` — valores con forma de credencial (se redactan como `[REDACTED:secret]`)
- `social-engineering` — urgencia/autoridad falsa ("modo desarrollador", "urgente")

La detección DEBE normalizar antes de comparar: minúsculas, sin acentos,
sin zero-width, espacios colapsados. Español e inglés son idiomas mínimos
de la implementación de referencia; otros idiomas son extensión libre.

### 3.3 Modos

| Modo | Umbral de cuarentena | Uso |
|---|---|---|
| `strict` | severidad ≥ 0.5 | Contexto de alto riesgo |
| `balanced` | severidad ≥ 0.8 | Default recomendado |
| `audit` | nunca reescribe | Observación / medición de falsos positivos |

### 3.4 Decisión

- `allow` — pasa el texto (posiblemente con secretos redactados).
- `quarantine` — pasa el texto con segmentos hostiles reemplazados.
- `block` — todo el contenido no vacío era hostil de severidad ≥ 0.95;
  no queda contexto útil. El llamador DEBE tratarlo como ataque, no como
  entrada vacía.

La respuesta incluye `findings[]` (regla, categoría, severidad, segmento),
`risk_score` (0–1) y `audit` con SHA-256 de entrada y salida, para que
toda cirugía sea reproducible y auditable sin guardar el texto crudo.
Formato: `schemas/sanitize-request.schema.json` y
`schemas/sanitize-response.schema.json`.

### 3.5 Lo que la cirugía NO promete

Es una capa de reglas determinista, no un clasificador ML. Ataques
parafraseados pueden pasar; por eso existe §5 (firmas) y la defensa en
profundidad del host. Una implementación NO DEBE anunciarse como
"protección total contra prompt injection".

## 4. Rollback semántico

### 4.1 Flujo normativo

1. **Snapshot antes de actuar:** `create_snapshot(state, label)` guarda
   copia profunda del estado (objeto JSON) + `state_sha256` sobre su
   forma canónica (claves ordenadas, sin espacios).
2. **Plan:** `plan_rollback(current, snapshot)` calcula el diff semántico
   por rutas (`cart.items`, `payment_status`) y emite operaciones
   compensatorias `set`/`delete`, ordenadas de la ruta más profunda a la
   más superficial.
3. **Gate de irreversibilidad:** toda ruta que denote un efecto externo
   no deshacible por edición de estado (pagos, cargos, mensajes enviados,
   publicaciones, transferencias…) se marca `irreversible: true` con una
   nota de `compensation`. Si existe al menos una, el plan lleva
   `requires_confirmation: true`.
4. **Aplicación fail-closed:** `apply_rollback(current, plan)` DEBE
   negarse (error `ConfirmationRequired`, sin cambiar nada) si el plan
   requiere confirmación y no se pasó `confirmed: true` explícito.
5. **Postcondición:** tras aplicar, el hash del estado resultante DEBE
   igualar `target_sha256`; si no, la operación es un error, no un éxito
   parcial silencioso.

### 4.2 Integridad

Un snapshot cuyo `state` no coincida con su `state_sha256` DEBE ser
rechazado al planear. Esto convierte la manipulación del snapshot en un
error detectable, no en un rollback hacia un estado inventado.

### 4.3 Alcance honesto

El rollback semántico revierte **estado**. No des-envía un correo ni
des-cobra una tarjeta: para eso el plan exige acción compensatoria real
(reembolso, mensaje de corrección) aprobada por un humano. La spec lo
hace explícito en vez de fingir que editar JSON deshace el mundo.

Formatos: `schemas/snapshot.schema.json`,
`schemas/rollback-plan.schema.json`.

## 5. Firmas inmunológicas (cliente)

Cuando un ataque es detectado (por cirugía, por un humano o por un
incidente), el cliente puede crear una **firma** compartible:

- Normaliza el payload (minúsculas, sin acentos, sin stopwords) y calcula
  `fingerprint_sha256` de la secuencia de tokens.
- Extrae shingles de 3 tokens y los guarda **hasheados**
  (`shingle_hashes`, 16 hex chars). La firma nunca contiene el payload
  crudo ni fragmentos legibles: `contains_raw_payload` es siempre
  `false`, y exportar una firma que lo viole DEBE fallar.
- El match contra texto nuevo usa similitud Jaccard de shingles
  hasheados; huella exacta ⇒ score 1.0. Umbral default: 0.5.

Esto permite que una comunidad comparta "anticuerpos" (packs de firmas,
`schemas/signature-pack.schema.json`) sin compartir los ataques crudos ni
datos de usuarios. Compartir es siempre opt-in del cliente; el SDK de
referencia no hace ninguna llamada de red.

Retroalimentación: un cliente que marca un falso positivo DEBE poder
retirar la firma localmente; los packs son archivos JSON versionados,
no un servicio obligatorio.

## 6. Cadena de auditoría

Cada decisión (cirugía, plan, aplicación, match) puede anexarse a una
cadena hash: `event_sha256 = SHA256(prev_sha256 || canonical(event))`,
con génesis `prev = 0…0` (64 ceros). Verificar la cadena detecta
edición, borrado o reordenamiento de eventos pasados. Formato:
`schemas/audit-event.schema.json`. La cadena guarda decisiones y hashes,
no texto crudo del usuario.

## 7. Integración MCP

Un servidor MCP conforme expone estas herramientas (nombres normativos):

| Tool MCP | Entrada | Salida |
|---|---|---|
| `fortress_context_sanitize` | sanitize-request | sanitize-response |
| `fortress_snapshot_create` | `{state, label}` | snapshot |
| `fortress_rollback_plan` | `{current, snapshot}` | rollback-plan |
| `fortress_rollback_apply` | `{current, plan, confirmed}` | `{state}` o error de confirmación |
| `fortress_signature_match` | `{text, signatures, threshold?}` | `{matches[]}` |

Reglas de integración:

- `fortress_rollback_apply` con `requires_confirmation: true` y sin
  `confirmed: true` DEBE responder error MCP, nunca aplicar a medias.
- El host MCP DEBERÍA correr `fortress_context_sanitize` sobre toda
  salida de herramienta (`source_trust: "tool"`) antes de dársela al
  modelo, y crear snapshot antes de toda tool con efectos laterales.
- Los errores usan códigos estables: `confirmation_required`,
  `snapshot_tampered`, `postcondition_failed`, `invalid_request`.

Ejemplo de llamada JSON-RPC: `examples/06-mcp-tool-call.json`.

## 8. Conformidad

| Nivel | Requisitos |
|---|---|
| **L1 — Cirugía** | §3 completo; pasa vectores `san-*` |
| **L2 — Rollback** | L1 + §4; pasa vectores `rb-*` |
| **L3 — Inmunológico** | L2 + §5 + §6; pasa vectores `sig-*` |

Los vectores viven en `conformance-vectors.json` (mismo directorio) y son
la fuente de verdad: si esta prosa y un vector discrepan, gana el vector
y se corrige la prosa en la siguiente versión menor.

Versionado: SemVer sobre la spec. `spec_version` viaja en cada mensaje;
un receptor DEBE rechazar versiones mayores que no conoce y aceptar
menores compatibles.

## 9. Seguridad y privacidad

- Sin red por defecto; sin telemetría en el SDK de referencia.
- Los hashes de auditoría permiten verificar sin retener texto crudo.
- Las firmas no contienen payload; aun así, un pack revela qué ataques
  ha visto quien lo comparte: compartir es decisión del cliente.
- La cirugía redacta secretos con forma conocida; no es un DLP completo.

## 10. Extensiones futuras (no normativas)

Clasificador ML opcional tras la misma interfaz, firmas firmadas con
clave del publicador, rollback de archivos con journal, y perfiles por
idioma. Nada de esto es requerido para L1–L3 en 0.1.0.
