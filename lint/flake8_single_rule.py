"""flake8 plugin: a Netpicker rule file holds only its rule function.

NPR001: everything other than imports and a module docstring must live inside the one rule function,
        so a rule is self-contained when it is copied into Netpicker (helpers, constants, ...).
NPR002: the file must define exactly one function, named ``rule_*``.

Applies to the folders in RULE_DIRS. Enabled in .flake8 under [flake8:local-plugins].
"""
import ast
from pathlib import PurePath

RULE_DIRS = ('ANTA', 'STIG')


def _describe(node: ast.stmt) -> str:
    if hasattr(node, 'name'):
        return f"'{node.name}'"
    targets = getattr(node, 'targets', None) or [getattr(node, 'target', None)]
    names = [t.id for t in targets if isinstance(t, ast.Name)]
    return f"'{', '.join(names)}'" if names else type(node).__name__.lower()


class SingleFunctionRuleChecker:
    name = 'netpicker-single-function-rule'
    version = '1.0.0'

    def __init__(self, tree: ast.Module, filename: str):
        self.tree = tree
        self.path = PurePath(filename)

    def _applies(self) -> bool:
        parts = [p for p in self.path.parts if p not in ('.', '')]
        return bool(parts) and parts[0] in RULE_DIRS and self.path.name.startswith('rule_')

    def run(self):
        if not self._applies():
            return
        functions = []
        for i, node in enumerate(self.tree.body):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            if i == 0 and isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                continue  # module docstring
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith('rule_'):
                functions.append(node)
                continue
            what = _describe(node)
            yield (node.lineno, node.col_offset,
                   f'NPR001 {what} is defined outside the rule function: move it inside the rule',
                   type(self))
        if len(functions) != 1:
            line = functions[1].lineno if len(functions) > 1 else 1
            yield (line, 0, f'NPR002 a rule file needs exactly one rule_* function, found {len(functions)}',
                   type(self))
