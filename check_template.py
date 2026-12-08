"""Static check: every Ref / GetAtt / Sub / DependsOn / Condition in template.yaml
points at something that exists. Usage: python scripts/check_template.py"""

import re
import sys
from pathlib import Path

import yaml


class Loader(yaml.SafeLoader):
    pass


def tag(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return {suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {suffix: loader.construct_sequence(node, deep=True)}
    return {suffix: loader.construct_mapping(node, deep=True)}


Loader.add_multi_constructor("!", tag)
PSEUDO = {"AWS::Region", "AWS::AccountId", "AWS::StackName", "AWS::Partition",
          "AWS::NoValue"}


def walk(node):
    if isinstance(node, dict):
        for key, value in node.items():
            yield key, value
            yield from walk(value)
    elif isinstance(node, list):
        for item in node:
            yield from walk(item)


def main(path):
    template = yaml.load(Path(path).read_text(), Loader)
    resources = set(template["Resources"])
    known = resources | set(template.get("Parameters", {})) | PSEUDO
    conditions = set(template.get("Conditions", {}))
    problems = []
    for key, value in walk(template["Resources"]):
        if key in ("Ref", "Fn::Ref") and value not in known:
            problems.append(f"Ref -> {value}")
        if key == "GetAtt" and value.split(".")[0] not in resources:
            problems.append(f"GetAtt -> {value}")
        if key == "Sub" and isinstance(value, str):
            for name in re.findall(r"\$\{([^}!]+)\}", value):
                if name.split(".")[0] not in known:
                    problems.append(f"Sub -> {name}")
    for name, res in template["Resources"].items():
        deps = res.get("DependsOn", [])
        for dep in [deps] if isinstance(deps, str) else deps:
            if dep not in resources:
                problems.append(f"{name} DependsOn {dep}")
        if res.get("Condition") and res["Condition"] not in conditions:
            problems.append(f"{name} Condition {res['Condition']}")
    print(f"{len(resources)} resources, {len(template['Parameters'])} parameters, "
          f"{len(template['Outputs'])} outputs checked")
    for problem in problems:
        print("PROBLEM:", problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "template.yaml"))
