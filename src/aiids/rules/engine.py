"""Moteur de règles : évalue des conditions Python sûres sur les faits du corrélateur."""

from __future__ import annotations

import ast
import operator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

RULES_DIR = Path(__file__).parent / "rules"
_BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.Mod: operator.mod, ast.FloorDiv: operator.floordiv,
}
_CMP = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
    ast.Gt: operator.gt, ast.GtE: operator.ge, ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
}
SEVERITIES = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(slots=True)
class Rule:
    """Règle de détection chargée depuis un YAML."""

    id: str
    description: str
    severity: str
    fact_type: str
    condition: str
    requirement: str
    attack_class: str
    recommendation: str = ""
    _code: ast.Expression = field(default=None, repr=False)  # type: ignore[assignment]


@dataclass(slots=True)
class Alert:
    """Alerte produite par une règle sur un fait."""

    rule_id: str
    severity: str
    description: str
    attack_class: str
    ts: float
    no: int
    src_ip: str
    dst_ip: str
    detail: dict[str, Any]
    requirement: str
    recommendation: str
    source: str = "rule"


class _SafeEval(ast.NodeVisitor):
    """Évaluateur d'expressions booléennes restreint (pas d'appel arbitraire)."""

    ALLOWED_CALLS = {"len", "abs", "min", "max", "int", "float", "str", "sum", "any", "all"}

    def __init__(self, names: dict[str, Any]) -> None:
        self.names = names

    def visit(self, node: ast.AST) -> Any:  # noqa: C901
        if isinstance(node, ast.Expression):
            return self.visit(node.body)
        if isinstance(node, ast.BoolOp):
            values = [self.visit(v) for v in node.values]
            return all(values) if isinstance(node.op, ast.And) else any(values)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not self.visit(node.operand)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -self.visit(node.operand)
        if isinstance(node, ast.BinOp):
            return _BINOPS[type(node.op)](self.visit(node.left), self.visit(node.right))
        if isinstance(node, ast.Compare):
            left = self.visit(node.left)
            for op, comparator in zip(node.ops, node.comparators, strict=True):
                right = self.visit(comparator)
                if not _CMP[type(op)](left, right):
                    return False
                left = right
            return True
        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id not in self.ALLOWED_CALLS:
                raise ValueError("appel non autorisé dans une condition de règle")
            args = [self.visit(a) for a in node.args]
            return __builtins__[node.func.id](*args) if isinstance(__builtins__, dict) \
                else getattr(__builtins__, node.func.id)(*args)
        if isinstance(node, ast.Subscript):
            return self.visit(node.value)[self.visit(node.slice)]
        if isinstance(node, ast.Attribute):
            return getattr(self.visit(node.value), node.attr)
        if isinstance(node, ast.Name):
            return self.names.get(node.id)
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return [self.visit(e) for e in node.elts]
        raise ValueError(f"expression non autorisée : {ast.dump(node)}")


def _get(fact: dict[str, Any], key: str) -> Any:
    """Accès par nom utilisé dans les conditions ; ``f`` reste le fait complet."""
    return fact.get(key)


class RuleEngine:
    """Charge les règles YAML et les applique aux faits."""

    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules
        self.by_type: dict[str, list[Rule]] = {}
        for rule in rules:
            self.by_type.setdefault(rule.fact_type, []).append(rule)

    @classmethod
    def from_dir(cls, path: str | Path = RULES_DIR) -> RuleEngine:
        """Charge toutes les règles d'un répertoire."""
        rules: list[Rule] = []
        for yaml_file in sorted(Path(path).glob("*.yaml")):
            data = yaml.safe_load(yaml_file.read_text(encoding="utf-8")) or {}
            for item in data.get("rules", []):
                rule = Rule(
                    id=item["id"], description=item["description"], severity=item["severity"],
                    fact_type=item["fact_type"], condition=item["condition"],
                    requirement=item.get("requirement", ""),
                    attack_class=item.get("attack_class", "unknown"),
                    recommendation=item.get("recommendation", ""),
                )
                if rule.severity not in SEVERITIES:
                    raise ValueError(f"gravité inconnue dans {rule.id}: {rule.severity}")
                rule._code = ast.parse(rule.condition, mode="eval")
                rules.append(rule)
        if not rules:
            raise ValueError(f"aucune règle chargée depuis {path}")
        return cls(rules)

    def evaluate(self, fact: dict[str, Any]) -> list[Alert]:
        """Applique les règles pertinentes à un fait et renvoie les alertes."""
        alerts: list[Alert] = []
        for rule in self.by_type.get(fact["type"], []):
            names = dict(fact)
            names["f"] = fact
            try:
                hit = _SafeEval(names).visit(rule._code)
            except (TypeError, KeyError, ValueError, ZeroDivisionError):
                continue
            if hit:
                alerts.append(Alert(
                    rule_id=rule.id, severity=rule.severity, description=rule.description,
                    attack_class=rule.attack_class, ts=fact.get("ts", 0.0),
                    no=fact.get("no", 0), src_ip=fact.get("src_ip", ""),
                    dst_ip=fact.get("dst_ip", ""),
                    detail={k: fact[k] for k in _detail_keys(fact)},
                    requirement=rule.requirement, recommendation=rule.recommendation,
                ))
        return alerts


def _detail_keys(fact: dict[str, Any]) -> list[str]:
    """Clés simples à conserver comme preuve (on écarte l'objet message brut)."""
    return [k for k, v in fact.items()
            if k not in ("msg", "errors") and isinstance(v, (str, int, float, bool))]
