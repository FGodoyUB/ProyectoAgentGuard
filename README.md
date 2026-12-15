# AgentGuard

AgentGuard es una librerÃ­a Python que aÃ±ade una capa de seguridad determinista a agentes basados en modelos de lenguaje (LLM). Inspecciona texto externo y contenido generado antes de entregarlo al agente o de utilizarlo en herramientas, mediante reglas configurables con expresiones regulares.

Es un proyecto de HabilitaciÃ³n Profesional desarrollado como MVP. Su objetivo es reducir riesgos como *prompt injection*, instrucciones maliciosas provenientes de documentos o pÃ¡ginas web y exposiciÃ³n de credenciales. No garantiza la detecciÃ³n de todos los ataques.

## Funcionalidades

- `RuleEngine`: anÃ¡lisis de texto mediante reglas en JSON, organizadas por alcance (`input`/`output`), categorÃ­a y severidad.
- `PolicyManager`: decisiones `ALLOW`, `WARN`, `NEUTRALIZE` y `BLOCK`.
- `InputFilter` y `OutputFilter`: validaciÃ³n de entrada y salida.
- `Neutralizer`: modificaciÃ³n de contenido seÃ±alado por reglas, cuando corresponde.
- `wrap_read_tool` y `wrap_write_tool`: protecciÃ³n de funciones Python de lectura y escritura.
- `SecurityLogger`: registro opcional de decisiones en formato JSONL.

La configuraciÃ³n incluida actualmente contiene **40 reglas**. TambiÃ©n es posible proporcionar un archivo JSON propio.

## InstalaciÃ³n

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

El nÃºcleo de AgentGuard no requiere instalar un framework de agentes ni Ollama.

## Uso bÃ¡sico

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

El wrapper de lectura evalÃºa el texto **devuelto** por la funciÃ³n. Puede utilizarse con documentos, respuestas de APIs o pÃ¡ginas descargadas con `requests`/`curl`, siempre que la aplicaciÃ³n envuelva la funciÃ³n correspondiente. No intercepta automÃ¡ticamente comandos de terminal, navegadores ni herramientas de cualquier framework. El wrapper de escritura evalÃºa el texto que se va a guardar o transmitir; no reemplaza los controles de permisos, rutas o destinos.

## Logging opcional

Para registrar decisiones de seguridad:

```python
from agentguard.logger import SecurityLogger

logger = SecurityLogger(log_path="agentguard.jsonl", log_allow=False)
input_filter = InputFilter(engine, policy, logger=logger)
output_filter = OutputFilter(engine, policy, logger=logger)
```

Por defecto se registran `WARN`, `NEUTRALIZE` y `BLOCK`. Se puede incluir `ALLOW` con `log_allow=True`. Los registros contienen informaciÃ³n sobre las reglas activadas; conviene proteger el acceso al archivo de auditorÃ­a, porque algunos patrones pueden incluir fragmentos del texto analizado.

## Tests

Desde la raÃ­z del repositorio:

```bash
python -m pytest tests -p no:cacheprovider
```

La suite actual contiene **99 tests**, que cubren reglas, filtros, polÃ­ticas, neutralizaciÃ³n, logger y wrappers. Se ejecutÃ³ correctamente en Windows y Linux durante el desarrollo.

## Demostraciones con agentes

Las demostraciones de LangChain admiten los modos `unsafe` (sin AgentGuard), `guard` (con protecciÃ³n) y `compare` (ambos). Incluyen escenarios de inyecciÃ³n, suplantaciÃ³n de mensajes, instrucciones codificadas y manipulaciÃ³n del flujo de trabajo.

Ejemplo con Ollama:

```bash
python examples/langchain_agentguard_demo_adversarial.py --provider ollama --model gpt-oss:20b --scenario conversation_spoofing --mode compare --prompt secure
```

Ejemplo con OpenAI API:

```bash
python examples/langchain_agentguard_demo_adversarial.py --provider openai --model gpt-5.4-mini --scenario conversation_spoofing --mode compare --prompt secure
```

Para usar OpenAI API es necesario configurar `OPENAI_API_KEY` en el entorno, sin aÃ±adirla al repositorio. TambiÃ©n se probÃ³ la reutilizaciÃ³n de los wrappers con OpenAI Agents SDK; esa demostraciÃ³n se encuentra en `examples/`.

### Ollama en otro equipo mediante Tailscale

El servidor Ollama puede ejecutarse en una computadora distinta de la que utiliza AgentGuard. En **Fish**, configurÃ¡ la URL del servidor accesible por Tailscale:

```fish
set -gx OLLAMA_BASE_URL "http://IP_TAILSCALE:11434"
```

ComprobÃ¡ el acceso con `curl $OLLAMA_BASE_URL/api/tags` y ejecutÃ¡ despuÃ©s la demo de Ollama. En este esquema, AgentGuard y LangChain se ejecutan en el equipo de presentaciÃ³n y Ollama en el equipo remoto. No es necesario exponer Ollama a Internet pÃºblica.

## Alcance y limitaciones

AgentGuard es una defensa adicional, no un sustituto de un buen *system prompt*, de los permisos de herramientas o de los controles de acceso. Su detecciÃ³n depende de las reglas configuradas; puede producir falsos positivos o no reconocer formulaciones nuevas, contenido ofuscado o ataques que requieran interpretaciÃ³n semÃ¡ntica. Un bloqueo puede impedir tambiÃ©n una lectura legÃ­tima si el documento contiene patrones sospechosos.

Las pruebas adversariales realizadas son demostraciones controladas, no un benchmark estadÃ­stico ni una garantÃ­a de seguridad universal. Las integraciones con frameworks se realizan envolviendo sus funciones Python de acceso a herramientas, sin interceptaciÃ³n automÃ¡tica de todos los mecanismos internos.

