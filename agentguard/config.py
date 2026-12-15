import json
from pathlib import Path
from importlib.resources import files

from agentguard.models import Rule, Severity


def load_rules(config_path: str | Path | None = None) -> list[Rule]:
    """
    Carga reglas de seguridad desde un archivo de configuración JSON.

    Si no se indica una ruta, utiliza las reglas distribuidas con AgentGuard.

    Se espera que el archivo JSON contenga una lista "rules".
    Cada elemento se convierte en un objeto Rule.
    """
    if config_path is None:
        # Reglas incluidas en el paquete, también al instalar desde un wheel.
        resource = files("agentguard").joinpath("rules.json")
        with resource.open("r", encoding="utf-8") as file:
            data = json.load(file)
    else:
        # Conserva la compatibilidad con rutas personalizadas.
        with Path(config_path).open("r", encoding="utf-8") as file:
            data = json.load(file)

    rules_data = data.get("rules", [])
    rules: list[Rule] = []

    for item in rules_data:
        rule = Rule(
            rule_id=item["id"],
            name=item.get("name", ""),
            scope=item.get("scope", "both"),
            category=item["category"],
            severity=Severity(item["severity"]),
            pattern=item["pattern"],
        )
        rules.append(rule)

    return rules