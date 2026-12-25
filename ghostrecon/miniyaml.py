"""Reads and writes the small part of YAML that GhostRecon's config files use.

GhostRecon must show its legal gate before it downloads anything, so it cannot
depend on PyYAML. Supported: nested maps, lists of scalars, and scalars.
"""
import json
import re


class YamlError(ValueError):
    pass


def _strip_comment(line):
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == "\\" and quote == '"':
                continue
            if ch == quote and line[i - 1] != "\\":
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
    return line.rstrip()


def _scalar(text):
    text = text.strip()
    if text.startswith('"'):
        try:
            return json.loads(text)
        except ValueError:
            raise YamlError(f"bad quoted value: {text}") from None
    if text.startswith("'"):
        if len(text) < 2 or not text.endswith("'"):
            raise YamlError(f"bad quoted value: {text}")
        return text[1:-1].replace("''", "'")
    if text == "[]":
        return []
    if text in ("", "null", "~"):
        return None
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return text


def loads(text):
    lines = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw)
        if line.strip():
            if "\t" in line[: len(line) - len(line.lstrip())]:
                raise YamlError(f"line {number}: indent with spaces, not tabs")
            lines.append((number, len(line) - len(line.lstrip()), line.strip()))
    value, end = _block(lines, 0, lines[0][1] if lines else 0)
    if end != len(lines):
        raise YamlError(f"line {lines[end][0]}: unexpected indentation")
    return value


def _block(lines, i, indent):
    if i < len(lines) and lines[i][2].startswith("- "):
        items = []
        while i < len(lines) and lines[i][1] == indent and lines[i][2].startswith("- "):
            items.append(_scalar(lines[i][2][2:]))
            i += 1
        return items, i
    result = {}
    while i < len(lines) and lines[i][1] == indent:
        number, _, content = lines[i]
        match = re.match(r"([\w.-]+):(?:\s+(.*))?$", content)
        if not match:
            raise YamlError(f"line {number}: expected 'key: value'")
        key, rest = match.group(1), match.group(2)
        i += 1
        if rest:
            result[key] = _scalar(rest)
        elif i < len(lines) and lines[i][1] > indent:
            result[key], i = _block(lines, i, lines[i][1])
        else:
            result[key] = None
    return result, i


def dumps(data, indent=0):
    pad = "  " * indent
    out = []
    for key, value in data.items():
        if isinstance(value, dict) and value:
            out.append(f"{pad}{key}:\n{dumps(value, indent + 1)}")
        elif isinstance(value, (list, tuple)) and value:
            out.append(f"{pad}{key}:\n" + "".join(f"{pad}  - {_dump(v)}\n" for v in value))
        elif isinstance(value, (list, tuple)):
            out.append(f"{pad}{key}: []\n")
        else:
            out.append(f"{pad}{key}: {_dump(value)}\n")
    return "".join(out)


def _dump(value):
    if value is None or value == {}:
        return "null"
    if isinstance(value, (bool, int, float, str)):
        return json.dumps(value)
    raise YamlError(f"cannot write {type(value).__name__}")
