"""Generate every mutant of one C source file with fixed, generic operators.

    python3 -m ai.mutate SOURCE OUT_DIR

Operators (each applied to every eligible site, in source order):
  STMT-DEL   delete one expression statement inside a function body
  STMT-SWAP  swap two adjacent expression statements of the same block
  COND-NEG   negate the condition of one `if` or `while`
  CONST-ZERO replace one non-zero integer literal with 0 (a zero becomes 1)
  CONST-DBL  replace one non-zero integer literal with twice its value

Eligible sites: statements and literals inside function bodies, and integer
literals in object-like #define lines. Calls whose only effect is a log message
(LOG_CALLS) and their arguments are excluded, since mutating them changes
nothing but text. Declarations are never deleted or swapped, though literals in
their initializers are sites; `case` label literals are sites too. `for`
conditions are not negated.

The operators know nothing about DMA, the device or the properties judged.
Output: one file per mutant plus manifest.json with the operator, the site
(line, column), the original and replacement text and a unified diff.
"""

import argparse
import difflib
import hashlib
import json
import re
import sys
from pathlib import Path

LOG_CALLS = ("pciinfo", "pcierr", "pciwarn", "printf", "syslog")
KEYWORDS = {"if", "else", "while", "for", "do", "switch", "case", "default", "return",
            "goto", "break", "continue", "sizeof"}
TYPE_WORDS = {"const", "volatile", "static", "unsigned", "signed", "int", "char", "short",
              "long", "float", "double", "void", "struct", "union", "enum", "FAR", "bool"}

TOKEN = re.compile(r"""
    (?P<comment>/\*.*?\*/|//[^\n]*)
  | (?P<string>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')
  | (?P<number>0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*)
  | (?P<ident>[A-Za-z_]\w*)
  | (?P<space>\s+)
  | (?P<punct>->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||.)
""", re.S | re.X)


def tokens(text):
    items = []
    for match in TOKEN.finditer(text):
        kind = match.lastgroup
        if kind in ("space", "comment"):
            continue
        items.append((kind, match.group(), match.start(), match.end()))
    return items


def directive_spans(text):
    """Character ranges of preprocessor lines (with continuations)."""
    spans = []
    position = 0
    for line in text.splitlines(keepends=True):
        if line.lstrip().startswith("#"):
            spans.append((position, position + len(line)))
        position += len(line)
    return spans


def inside(offset, spans):
    return any(start <= offset < end for start, end in spans)


def number_value(literal):
    digits = literal.rstrip("uUlL")
    return int(digits, 16) if digits[:2].lower() == "0x" else int(digits, 10)


def format_like(literal, value):
    digits = literal.rstrip("uUlL")
    suffix = literal[len(digits):]
    if digits[:2].lower() == "0x":
        return f"0x{value:x}{suffix}"
    return f"{value}{suffix}"


class Body:
    """Statements of one function body, as token index ranges."""

    def __init__(self):
        self.statements = []  # (first, last, block_id, kind)


def analyse(text):
    """Find function bodies, statements, conditions and literals."""
    items = [token for token in tokens(text) if not inside(token[2], directive_spans(text))]
    statements = []  # (first, last, block, kind)
    conditions = []  # (open_paren, close_paren)
    literals = []    # token index
    depth = 0
    block_stack = []
    block_counter = 0
    start = None
    paren = 0
    log_until = -1
    index = 0
    while index < len(items):
        kind, value, _, _ = items[index]
        if value == "{":
            if depth == 0 and not (index > 0 and items[index - 1][1] == ")"):
                # Aggregate initializer or type body at file scope: skip it whole.
                nest = 0
                while index < len(items):
                    nest += {"{": 1, "}": -1}.get(items[index][1], 0)
                    if nest == 0:
                        break
                    index += 1
                index += 1
                start = None
                continue
            depth += 1
            block_counter += 1
            block_stack.append(block_counter)
            start = None
        elif value == "}":
            depth -= 1
            if block_stack:
                block_stack.pop()
            start = None
        elif depth >= 1:
            if start is None:
                start = index
            if value == "(":
                paren += 1
            elif value == ")":
                paren -= 1
            if kind == "ident" and value in ("if", "while") and items[index + 1][1] == "(":
                close = match_paren(items, index + 1)
                conditions.append((index + 1, close))
                index = close
                start = None
            elif kind == "ident" and value in LOG_CALLS and index + 1 < len(items) \
                    and items[index + 1][1] == "(":
                log_until = match_paren(items, index + 1)
            elif kind == "number" and index > log_until:
                literals.append(index)
            if value == ";" and paren == 0 and start is not None:
                statements.append((start, index, block_stack[-1], classify(items, start, index)))
                start = None
            elif value == ":" and paren == 0 and start is not None and \
                    items[start][1] in ("case", "default"):
                start = None
        elif kind == "number" and depth == 0:
            pass
        index += 1
    return items, statements, conditions, literals


def match_paren(items, open_index):
    nest = 0
    for index in range(open_index, len(items)):
        nest += {"(": 1, ")": -1}.get(items[index][1], 0)
        if nest == 0:
            return index
    raise ValueError("unbalanced parenthesis")


def classify(items, first, last):
    head = items[first][1]
    if head in KEYWORDS:
        return "control"
    if head in TYPE_WORDS or (items[first][0] == "ident" and head.endswith("_t") and
                              items[first + 1][0] == "ident"):
        return "declaration"
    if items[first][0] == "ident" and head in LOG_CALLS:
        return "log"
    if items[first][0] == "ident" and items[first + 1][0] in ("ident", "punct") and \
            items[first + 1][1] == "*" and items[first + 2][0] == "ident" and \
            items[first + 2][1] != head:
        return "declaration"
    return "expression"


def define_literals(text):
    """Integer literals in object-like #define lines: (start, end, literal)."""
    found = []
    for match in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+\w+[ \t]+([^\n]*)$", text, re.M):
        body_start = match.start(1)
        body = match.group(1)
        if match.group(0).split()[1].endswith("(") or "(" in match.group(0).split()[1]:
            continue
        cleaned = re.sub(r"/\*.*?\*/", lambda m: " " * len(m.group()), body)
        for literal in re.finditer(r"\b(0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*)\b", cleaned):
            found.append((body_start + literal.start(), body_start + literal.end(),
                          literal.group()))
    return found


def position(text, offset):
    line = text.count("\n", 0, offset) + 1
    column = offset - (text.rfind("\n", 0, offset) + 1) + 1
    return line, column


def statement_span(text, items, first, last):
    """The statement's characters including its leading indentation and newline."""
    begin = items[first][2]
    end = items[last][3]
    line_start = text.rfind("\n", 0, begin) + 1
    if text[line_start:begin].strip() == "":
        begin = line_start
    if text[end:end + 1] == "\n":
        end += 1
    return begin, end


def unified(before, after, name):
    return "".join(difflib.unified_diff(before.splitlines(keepends=True),
                                        after.splitlines(keepends=True),
                                        "a/" + name, "b/" + name, n=3))


def mutants(text):
    items, statements, conditions, literals = analyse(text)
    produced = []

    def add(operator, offset, begin, end, replacement):
        mutated = text[:begin] + replacement + text[end:]
        line, column = position(text, offset)
        produced.append({"operator": operator, "line": line, "column": column,
                         "original": text[begin:end], "replacement": replacement,
                         "text": mutated})

    expressions = [entry for entry in statements if entry[3] == "expression"]
    for first, last, _, _ in expressions:
        begin, end = statement_span(text, items, first, last)
        add("STMT-DEL", items[first][2], begin, end, "")
    for (first_a, last_a, block_a, _), (first_b, last_b, block_b, _) in zip(statements,
                                                                            statements[1:]):
        if block_a != block_b or (first_a, last_a, block_a, "expression") not in expressions \
                or (first_b, last_b, block_b, "expression") not in expressions:
            continue
        if any(items[index][1] in ("{", "}") for index in range(last_a, first_b)):
            continue
        a = text[items[first_a][2]:items[last_a][3]]
        b = text[items[first_b][2]:items[last_b][3]]
        begin, end = items[first_a][2], items[last_b][3]
        between = text[items[last_a][3]:items[first_b][2]]
        add("STMT-SWAP", begin, begin, end, b + between + a)
    for open_index, close_index in conditions:
        begin, end = items[open_index][3], items[close_index][2]
        add("COND-NEG", begin, begin, end, "!(" + text[begin:end] + ")")
    sites = [(items[index][2], items[index][3], items[index][1]) for index in literals]
    sites += define_literals(text)
    for begin, end, literal in sorted(sites):
        value = number_value(literal)
        add("CONST-ZERO", begin, begin, end, format_like(literal, 0 if value else 1))
        if value:
            add("CONST-DBL", begin, begin, end, format_like(literal, value * 2))
    return produced


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("out", type=Path)
    arguments = parser.parse_args()
    text = arguments.source.read_text(encoding="utf-8")
    arguments.out.mkdir(parents=True, exist_ok=False)
    manifest = {"source": str(arguments.source),
                "source_sha256": hashlib.sha256(text.encode()).hexdigest(),
                "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "mutants": []}
    for number, mutant in enumerate(mutants(text), 1):
        identifier = f"G{number:03d}"
        path = arguments.out / f"{identifier}.c"
        path.write_text(mutant["text"], encoding="utf-8")
        diff = unified(text, mutant["text"], arguments.source.name)
        manifest["mutants"].append({
            "id": identifier, "operator": mutant["operator"], "line": mutant["line"],
            "column": mutant["column"], "original": mutant["original"],
            "replacement": mutant["replacement"], "diff": diff,
            "sha256": hashlib.sha256(mutant["text"].encode()).hexdigest()})
    (arguments.out / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n",
                                                 encoding="utf-8")
    counts = {}
    for entry in manifest["mutants"]:
        counts[entry["operator"]] = counts.get(entry["operator"], 0) + 1
    print(json.dumps(counts), len(manifest["mutants"]))


if __name__ == "__main__":
    sys.exit(main())
