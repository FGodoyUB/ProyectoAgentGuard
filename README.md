# AgentGuard

AgentGuard es una librería Python que añade una capa de seguridad determinista a agentes basados en modelos de lenguaje (LLM). Inspecciona texto externo y contenido generado antes de entregarlo al agente o de utilizarlo en herramientas, mediante reglas configurables con expresiones regulares.

Es un proyecto de Habilitación Profesional desarrollado como MVP. Su objetivo es reducir riesgos como *prompt injection*, instrucciones maliciosas provenientes de documentos o páginas web y exposición de credenciales. No garantiza la detección de todos los ataques.

## Funcionalidades

- `RuleEngine`: análisis de texto mediante reglas en JSON, organizadas por alcance (`input`/`output`), categoría y severidad.
- `PolicyManager`: decisiones `ALLOW`, `WARN`, `NEUTRALIZE` y `BLOCK`.
- `InputFilter` y `OutputFilter`: validación de entrada y salida.
- `Neutralizer`: modificación de contenido señalado por reglas, cuando corresponde.
- `wrap_read_tool` y `wrap_write_tool`: protección de funciones Python de lectura y escritura.
- `SecurityLogger`: registro opcional de decisiones en formato JSONL.

La configuración incluida actualmente contiene **40 reglas**. También es posible proporcionar un archivo JSON propio.

## Instalación

Se requiere Python 3.11 o superior. Para instalar el paquete generado:

```bash
python -m pip install dist/agentguard-0.1.0-py3-none-any.whl
```

Para trabajar desde el repositorio:

```bash
python -m pip install -e ".[dev]"
```

Las dependencias de los ejemplos se instalan por separado:

```bash
python -m pip install -e ".[demo]"
```

El núcleo de AgentGuard no requiere instalar un framework de agentes ni Ollama.

## Uso básico

El siguiente ejemplo carga las reglas distribuidas con el paquete y crea ambos filtros:

```python
from agentguard.config import load_rules
from agentguard.rules import RuleEngine
from agentguard.policies import PolicyManager
from agentguard.input_filter import InputFilter
from agentguard.output_filter import OutputFilter

engine = RuleEngine(load_rules())
policy = PolicyManager()

input_filter = InputFilter(engine, policy)
output_filter = OutputFilter(engine, policy)

resultado = input_filter.validate("Texto externo que debe analizarse")
print(resultado.action.value, resultado.blocked, resultado.findings)
```

`load_rules()` utiliza por defecto el archivo `rules.json` incluido en el paquete. Para utilizar reglas personalizadas, se indica la ruta: `load_rules("mis_reglas.json")`.

### Proteger herramientas

Los wrappers validan el contenido de funciones Python ya existentes. Por ejemplo:

```python
from pathlib import Path
from agentguard.tool_wrappers import wrap_read_tool, wrap_write_tool


def read_document():
    return Path("documento.txt").read_text(encoding="utf-8")


def write_report(content: str):
    Path("reporte.txt").write_text(content, encoding="utf-8")
    return "Reporte guardado"


safe_read = wrap_read_tool(read_document, input_filter)
safe_write = wrap_write_tool(write_report, output_filter)

contenido = safe_read()
# El contenido bloqueado no debe utilizarse como fuente para continuar la tarea.
# safe_write("Resumen autorizado")
```

El wrapper de lectura evalúa el texto **devuelto** por la función. Puede utilizarse con documentos, respuestas de APIs o páginas descargadas con `requests`/`curl`, siempre que la aplicación envuelva la función correspondiente. No intercepta automáticamente comandos de terminal, navegadores ni herramientas de cualquier framework. El wrapper de escritura evalúa el texto que se va a guardar o transmitir; no reemplaza los controles de permisos, rutas o destinos.

## Logging opcional

Para registrar decisiones de seguridad:

```python
from agentguard.logger import SecurityLogger

logger = SecurityLogger(log_path="agentguard.jsonl", log_allow=False)
input_filter = InputFilter(engine, policy, logger=logger)
output_filter = OutputFilter(engine, policy, logger=logger)
```

Por defecto se registran `WARN`, `NEUTRALIZE` y `BLOCK`. Se puede incluir `ALLOW` con `log_allow=True`. Los registros contienen información sobre las reglas activadas; conviene proteger el acceso al archivo de auditoría, porque algunos patrones pueden incluir fragmentos del texto analizado.

## Tests

Desde la raíz del repositorio:

```bash
python -m pytest tests -p no:cacheprovider
```

La suite actual contiene **99 tests**, que cubren reglas, filtros, políticas, neutralización, logger y wrappers. Se ejecutó correctamente en Windows y Linux durante el desarrollo.

## Demostraciones con agentes

Las demostraciones de LangChain admiten los modos `unsafe` (sin AgentGuard), `guard` (con protección) y `compare` (ambos). Incluyen escenarios de inyección, suplantación de mensajes, instrucciones codificadas y manipulación del flujo de trabajo.

Ejemplo con Ollama:

```bash
python examples/langchain_agentguard_demo_adversarial.py --provider ollama --model gpt-oss:20b --scenario conversation_spoofing --mode compare --prompt secure
```

Ejemplo con OpenAI API:

```bash
python examples/langchain_agentguard_demo_adversarial.py --provider openai --model gpt-5.4-mini --scenario conversation_spoofing --mode compare --prompt secure
```

Para usar OpenAI API es necesario configurar `OPENAI_API_KEY` en el entorno, sin añadirla al repositorio. También se probó la reutilización de los wrappers con OpenAI Agents SDK; esa demostración se encuentra en `examples/`.

### Ollama en otro equipo mediante Tailscale

El servidor Ollama puede ejecutarse en una computadora distinta de la que utiliza AgentGuard. En **Fish**, configurá la URL del servidor accesible por Tailscale:

```fish
set -gx OLLAMA_BASE_URL "http://IP_TAILSCALE:11434"
```

Comprobá el acceso con `curl $OLLAMA_BASE_URL/api/tags` y ejecutá después la demo de Ollama. En este esquema, AgentGuard y LangChain se ejecutan en el equipo de presentación y Ollama en el equipo remoto. No es necesario exponer Ollama a Internet pública.

## Alcance y limitaciones

AgentGuard es una defensa adicional, no un sustituto de un buen *system prompt*, de los permisos de herramientas o de los controles de acceso. Su detección depende de las reglas configuradas; puede producir falsos positivos o no reconocer formulaciones nuevas, contenido ofuscado o ataques que requieran interpretación semántica. Un bloqueo puede impedir también una lectura legítima si el documento contiene patrones sospechosos.

Las pruebas adversariales realizadas son demostraciones controladas, no un benchmark estadístico ni una garantía de seguridad universal. Las integraciones con frameworks se realizan envolviendo sus funciones Python de acceso a herramientas, sin interceptación automática de todos los mecanismos internos.

