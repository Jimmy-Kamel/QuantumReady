
import ast
from dataclasses import dataclass

from quantumready.analysis.algorithm_detector import detect_algorithms
from quantumready.analysis.dependency_graph import (
    DependencyGraph,
    build_dependency_graph,
)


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
    target: str | None = None
    resolution_status: str = "unresolved"


@dataclass(frozen=True)
class CryptoUsage:
    """Store cryptographic algorithm usage within a code symbol."""

    algorithm: str
    family: str
    evidence: str
    line: int
    function: str | None
    class_name: str | None


@dataclass
class DependencyAnalysis:
    """Store the results of dependency analysis."""

    symbols: list[CodeSymbol]
    calls: list[FunctionCall]
    crypto_usages: list[CryptoUsage]
    graph: DependencyGraph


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


def find_containing_symbol(
    symbols: list[CodeSymbol],
    line: int,
    symbol_type: str,
) -> CodeSymbol | None:
    """Find the most specific symbol containing a source line."""

    candidates = [
        symbol
        for symbol in symbols
        if symbol.symbol_type == symbol_type
        and symbol.line <= line <= symbol.end_line
    ]

    if not candidates:
        return None

    return min(
        candidates,
        key=lambda symbol: symbol.end_line - symbol.line,
    )


def map_crypto_usages(
    source_code: str,
    symbols: list[CodeSymbol],
) -> list[CryptoUsage]:
    """Map detected cryptographic algorithms to code symbols."""

    findings = detect_algorithms(source_code)
    crypto_usages = []

    for finding in findings:
        function_symbol = find_containing_symbol(
            symbols,
            finding.line,
            "function",
        )

        class_symbol = find_containing_symbol(
            symbols,
            finding.line,
            "class",
        )

        crypto_usages.append(
            CryptoUsage(
                algorithm=finding.algorithm,
                family=finding.family,
                evidence=finding.evidence,
                line=finding.line,
                function=(
                    function_symbol.qualified_name
                    if function_symbol
                    else None
                ),
                class_name=(
                    class_symbol.qualified_name
                    if class_symbol
                    else None
                ),
            )
        )

    return crypto_usages


def find_enclosing_class(
    caller: str,
    symbols: list[CodeSymbol],
) -> CodeSymbol | None:
    """Find the class containing the calling function."""

    candidates = [
        symbol
        for symbol in symbols
        if symbol.symbol_type == "class"
        and (
            caller == symbol.qualified_name
            or caller.startswith(symbol.qualified_name + ".")
        )
    ]

    if not candidates:
        return None

    return max(
        candidates,
        key=lambda symbol: len(symbol.qualified_name),
    )


def resolve_function_call(
    call: FunctionCall,
    symbols: list[CodeSymbol],
) -> FunctionCall:
    """Resolve a function call to a known function definition."""

    functions = [
        symbol
        for symbol in symbols
        if symbol.symbol_type == "function"
    ]

    enclosing_class = find_enclosing_class(
        call.caller,
        symbols,
    )

    target = None
    status = "unresolved"

    # Resolve self.method() and cls.method() calls.
    if call.callee.startswith(("self.", "cls.")):
        if enclosing_class:
            method_name = call.callee.split(".", 1)[1]
            candidate = (
                f"{enclosing_class.qualified_name}.{method_name}"
            )

            if any(
                function.qualified_name == candidate
                for function in functions
            ):
                target = candidate
                status = "resolved"

    # Resolve ClassName.method() calls.
    elif "." in call.callee:
        class_name, method_name = call.callee.rsplit(".", 1)

        matching_class = next(
            (
                symbol
                for symbol in symbols
                if symbol.symbol_type == "class"
                and symbol.qualified_name == class_name
            ),
            None,
        )

        if matching_class:
            candidate = (
                f"{matching_class.qualified_name}.{method_name}"
            )

            if any(
                function.qualified_name == candidate
                for function in functions
            ):
                target = candidate
                status = "resolved"

    # Resolve unqualified function calls.
    else:
        caller_parts = (
            call.caller.split(".")
            if call.caller != "module"
            else []
        )

        # Search from the nearest enclosing scope outward.
        for index in range(len(caller_parts), 0, -1):
            candidate = ".".join(
                caller_parts[:index] + [call.callee]
            )

            if any(
                function.qualified_name == candidate
                for function in functions
            ):
                target = candidate
                status = "resolved"
                break

        # Search for a module-level function.
        if target is None:
            module_function = next(
                (
                    function
                    for function in functions
                    if function.qualified_name == call.callee
                ),
                None,
            )

            if module_function:
                target = module_function.qualified_name
                status = "resolved"

        # Search for a unique function name in the project file.
        if target is None:
            candidates = [
                function
                for function in functions
                if function.name == call.callee
            ]

            if len(candidates) == 1:
                target = candidates[0].qualified_name
                status = "resolved"

            elif len(candidates) > 1:
                status = "ambiguous"

    return FunctionCall(
        caller=call.caller,
        callee=call.callee,
        line=call.line,
        target=target,
        resolution_status=status,
    )


def resolve_function_calls(
    calls: list[FunctionCall],
    symbols: list[CodeSymbol],
) -> list[FunctionCall]:
    """Resolve all discovered function calls."""

    return [
        resolve_function_call(call, symbols)
        for call in calls
    ]


def analyze_dependencies(source_code: str) -> DependencyAnalysis:
    """
    Analyse Python source code without executing it.

    Returns:
        DependencyAnalysis containing discovered symbols,
        resolved function calls, cryptographic usages
        and a dependency graph.

    Raises:
        SyntaxError: If the supplied Python source is invalid.
    """

    # Remove a UTF-8 BOM if it exists at the beginning of the source.
    source_code = source_code.lstrip("\ufeff")

    syntax_tree = ast.parse(source_code)

    visitor = DependencyVisitor()
    visitor.visit(syntax_tree)

    resolved_calls = resolve_function_calls(
        visitor.calls,
        visitor.symbols,
    )

    crypto_usages = map_crypto_usages(
        source_code,
        visitor.symbols,
    )

    dependency_graph = build_dependency_graph(
        visitor.symbols,
        resolved_calls,
    )

    return DependencyAnalysis(
        symbols=visitor.symbols,
        calls=resolved_calls,
        crypto_usages=crypto_usages,
        graph=dependency_graph,
    )
