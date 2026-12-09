
import unittest

from quantumready.analysis.crypto_dependency_mapper import (
    CryptographicDependency,
)
from quantumready.analysis.dependency_graph import (
    DependencyEdge,
    DependencyGraph,
)
from quantumready.analysis.quantum_risk_propagation import (
    build_reverse_dependency_index,
    find_affected_callers,
    propagate_quantum_risk,
)


class TestQuantumRiskPropagation(unittest.TestCase):

    def create_dependency(
        self,
        symbol="crypto.encrypt",
        algorithm="RSA",
        line=10,
    ):
        return CryptographicDependency(
            module_name="crypto",
            file_path="crypto.py",
            algorithm=algorithm,
            family=algorithm,
            evidence=f"{algorithm.lower()}.operation",
            line=line,
            symbol=symbol,
            symbol_type="function" if symbol else "module",
        )

    def create_graph(self, nodes, edges):
        return DependencyGraph(
            nodes=nodes,
            edges=edges,
            unresolved_calls=[],
        )

    def test_propagates_risk_to_direct_caller(self):

        graph = self.create_graph(
            nodes=[
                "app.main",
                "crypto.encrypt",
            ],
            edges=[
                DependencyEdge(
                    source="app.main",
                    target="crypto.encrypt",
                    callee="encrypt",
                    line=5,
                )
            ],
        )

        results = propagate_quantum_risk(
            [self.create_dependency()],
            graph,
        )

        self.assertEqual(len(results), 1)

        result = results[0]

        self.assertEqual(result.risk_level, "Critical")
        self.assertEqual(result.quantum_algorithm, "Shor")
        self.assertEqual(result.propagation_status, "propagated")

        self.assertEqual(
            result.affected_symbols,
            (
                "crypto.encrypt",
                "app.main",
            ),
        )

        self.assertEqual(
            result.propagated_symbols,
            ("app.main",),
        )

    def test_propagates_risk_transitively(self):

        graph = self.create_graph(
            nodes=[
                "app.main",
                "service.process",
                "crypto.encrypt",
            ],
            edges=[
                DependencyEdge(
                    source="app.main",
                    target="service.process",
                    callee="process",
                    line=5,
                ),
                DependencyEdge(
                    source="service.process",
                    target="crypto.encrypt",
                    callee="encrypt",
                    line=10,
                ),
            ],
        )

        results = propagate_quantum_risk(
            [self.create_dependency()],
            graph,
        )

        result = results[0]

        self.assertEqual(
            result.affected_symbols,
            (
                "crypto.encrypt",
                "service.process",
                "app.main",
            ),
        )

        self.assertEqual(
            result.propagation_paths,
            (
                (
                    "crypto.encrypt",
                    "service.process",
                ),
                (
                    "crypto.encrypt",
                    "service.process",
                    "app.main",
                ),
            ),
        )

    def test_preserves_direct_risk_without_callers(self):

        graph = self.create_graph(
            nodes=["crypto.encrypt"],
            edges=[],
        )

        results = propagate_quantum_risk(
            [self.create_dependency()],
            graph,
        )

        result = results[0]

        self.assertEqual(
            result.propagation_status,
            "direct_only",
        )

        self.assertEqual(
            result.affected_symbols,
            ("crypto.encrypt",),
        )

        self.assertEqual(
            result.propagated_symbols,
            (),
        )

    def test_preserves_module_level_crypto_usage(self):

        graph = self.create_graph(
            nodes=["app.main"],
            edges=[],
        )

        results = propagate_quantum_risk(
            [
                self.create_dependency(
                    symbol=None,
                    algorithm="SHA-256",
                )
            ],
            graph,
        )

        result = results[0]

        self.assertEqual(
            result.propagation_status,
            "module_level_unmapped",
        )

        self.assertIsNone(result.source_symbol)
        self.assertEqual(result.affected_symbols, ())
        self.assertEqual(result.risk_level, "Moderate")

    def test_handles_symbol_missing_from_graph(self):

        graph = self.create_graph(
            nodes=["app.main"],
            edges=[],
        )

        results = propagate_quantum_risk(
            [
                self.create_dependency(
                    symbol="crypto.missing_function",
                )
            ],
            graph,
        )

        result = results[0]

        self.assertEqual(
            result.propagation_status,
            "symbol_not_in_graph",
        )

        self.assertEqual(result.affected_symbols, ())

    def test_handles_cyclic_dependencies(self):

        graph = self.create_graph(
            nodes=[
                "app.main",
                "service.process",
                "crypto.encrypt",
            ],
            edges=[
                DependencyEdge(
                    source="app.main",
                    target="service.process",
                    callee="process",
                    line=5,
                ),
                DependencyEdge(
                    source="service.process",
                    target="crypto.encrypt",
                    callee="encrypt",
                    line=10,
                ),
                DependencyEdge(
                    source="crypto.encrypt",
                    target="app.main",
                    callee="main",
                    line=15,
                ),
            ],
        )

        results = propagate_quantum_risk(
            [self.create_dependency()],
            graph,
        )

        result = results[0]

        self.assertEqual(
            result.affected_symbols,
            (
                "crypto.encrypt",
                "service.process",
                "app.main",
            ),
        )

        self.assertEqual(
            len(result.affected_symbols),
            len(set(result.affected_symbols)),
        )

    def test_preserves_unknown_algorithm_risk(self):

        graph = self.create_graph(
            nodes=["crypto.operation"],
            edges=[],
        )

        results = propagate_quantum_risk(
            [
                self.create_dependency(
                    symbol="crypto.operation",
                    algorithm="UNKNOWN",
                )
            ],
            graph,
        )

        self.assertEqual(
            results[0].risk_level,
            "Unassessed",
        )

        self.assertEqual(
            results[0].propagation_status,
            "direct_only",
        )

    def test_reverse_dependency_index(self):

        graph = self.create_graph(
            nodes=[
                "app.main",
                "service.process",
                "crypto.encrypt",
            ],
            edges=[
                DependencyEdge(
                    source="app.main",
                    target="service.process",
                    callee="process",
                    line=5,
                ),
                DependencyEdge(
                    source="service.process",
                    target="crypto.encrypt",
                    callee="encrypt",
                    line=10,
                ),
            ],
        )

        reverse_index = build_reverse_dependency_index(graph)

        self.assertEqual(
            reverse_index["crypto.encrypt"],
            ["service.process"],
        )

        self.assertEqual(
            reverse_index["service.process"],
            ["app.main"],
        )

    def test_finds_affected_callers(self):

        reverse_index = {
            "crypto.encrypt": ["service.process"],
            "service.process": ["app.main"],
            "app.main": [],
        }

        affected, paths = find_affected_callers(
            "crypto.encrypt",
            reverse_index,
        )

        self.assertEqual(
            affected,
            [
                "service.process",
                "app.main",
            ],
        )

        self.assertEqual(
            paths,
            [
                (
                    "crypto.encrypt",
                    "service.process",
                ),
                (
                    "crypto.encrypt",
                    "service.process",
                    "app.main",
                ),
            ],
        )


if __name__ == "__main__":
    unittest.main()
