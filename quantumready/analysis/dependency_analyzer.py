
import ast
from dataclasses import dataclass


@dataclass(frozen=True)
class CodeSymbol:
    """Store information about a Python function or class."""

    name: str
    qualified_name: str
    symbol_type: str
    line: int
    end_line: int


@dataclass(frozen=True)
class FunctionCall:
    """Store information about a function or method call."""

    caller: str
    callee: str
    line: int


@dataclass
class DependencyAnalysis:
    """Store the results of dependency analysis."""

    symbols: list[CodeSymbol]
    calls: list[FunctionCall]


class DependencyVisitor(ast.NodeVisitor):
    """Discover Python classes, functions and function calls."""

    def __init__(self):
        self.symbols = []
        self.calls = []
        self.scope_stack = []

    def get_qualified_name(self, name: str) -> str:
        """Build a qualified name using the current scope."""

        if self.scope_stack:
            return ".".join(self.scope_stack + [name])

        return name

    def get_call_name(self, node: ast.AST) -> str:
        """Convert a function call into a readable name."""

        if isinstance(node, ast.Name):
            return node.id

        if isinstance(node, ast.Attribute):
            parent = self.get_call_name(node.value)
            return f"{parent}.{node.attr}"

        return ""

    def visit_ClassDef(self, node: ast.ClassDef):
        """Discover classes and analyse their contents."""

        qualified_name = self.get_qualified_name(node.name)

        self.symbols.append(
            CodeSymbol(
                name=node.name,
                qualified_name=qualified_name,
                symbol_type="class",
                line=node.lineno,
                end_line=getattr(node, "end_lineno", node.lineno),
            )
        )

        self.scope_stack.append(node.name)

        for child in node.body:
            self.visit(child)

        self.scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef):
        """Discover regular functions."""

        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        """Discover asynchronous functions."""

        self._visit_function(node)

    def _visit_function(self, node):
        """Register a function and analyse its body."""

        qualified_name = self.get_qualified_name(node.name)

        self.symbols.append(
            CodeSymbol(
                name=node.name,
                qualified_name=qualified_name,
                symbol_type="function",
                line=node.lineno,
                end_line=getattr(node, "end_lineno", node.lineno),
            )
        )

        self.scope_stack.append(node.name)

        for child in node.body:
            self.visit(child)

        self.scope_stack.pop()

    def visit_Call(self, node: ast.Call):
        """Record function calls and their locations."""

        caller = (
            ".".join(self.scope_stack)
            if self.scope_stack
            else "module"
        )

        callee = self.get_call_name(node.func)

        if callee:
            self.calls.append(
                FunctionCall(
                    caller=caller,
                    callee=callee,
                    line=node.lineno,
                )
            )

        self.generic_visit(node)


def analyze_dependencies(source_code: str) -> DependencyAnalysis:
    """
    Analyse Python source code without executing it.

    Returns:
        DependencyAnalysis containing discovered symbols and calls.

    Raises:
        SyntaxError: If the supplied Python source is invalid.
    """

    syntax_tree = ast.parse(source_code)

    visitor = DependencyVisitor()
    visitor.visit(syntax_tree)

    return DependencyAnalysis(
        symbols=visitor.symbols,
        calls=visitor.calls,
    )
