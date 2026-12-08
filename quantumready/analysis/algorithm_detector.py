import ast
from dataclasses import dataclass


@dataclass(frozen=True)
class AlgorithmFinding:
    algorithm: str
    family: str
    quantum_risk: str
    evidence: str
    line: int


# Known cryptographic API patterns.
# These patterns are matched against Python function and class calls.
ALGORITHM_PATTERNS = {
    "RSA": {
        "patterns": (
            "rsa.generate_private_key",
            "rsa.rsaprivatenumbers",
            "rsa.rsapublicnumbers",
            "rsa.import_key",
            "rsa.generate",
        ),
        "family": "Asymmetric Encryption",
        "quantum_risk": "High",
    },
    "ECC": {
        "patterns": (
            "ec.generate_private_key",
            "ec.secp256r1",
            "ec.secp384r1",
            "ec.secp521r1",
        ),
        "family": "Elliptic Curve Cryptography",
        "quantum_risk": "High",
    },
    "ECDSA": {
        "patterns": (
            "ec.ecdsa",
            "ecdsa.sign",
            "ecdsa.verify",
        ),
        "family": "Digital Signature",
        "quantum_risk": "High",
    },
    "DSA": {
        "patterns": (
            "dsa.generate_private_key",
            "dsa.generate",
        ),
        "family": "Digital Signature",
        "quantum_risk": "High",
    },
    "AES": {
        "patterns": (
            "algorithms.aes",
            "aes.new",
            "aesgcm",
        ),
        "family": "Symmetric Encryption",
        "quantum_risk": "Moderate",
    },
    "SHA-1": {
        "patterns": (
            "hashlib.sha1",
            "hashes.sha1",
        ),
        "family": "Cryptographic Hash",
        "quantum_risk": "Moderate",
    },
    "SHA-256": {
        "patterns": (
            "hashlib.sha256",
            "hashes.sha256",
        ),
        "family": "Cryptographic Hash",
        "quantum_risk": "Low",
    },
    "SHA-384": {
        "patterns": (
            "hashlib.sha384",
            "hashes.sha384",
        ),
        "family": "Cryptographic Hash",
        "quantum_risk": "Low",
    },
    "SHA-512": {
        "patterns": (
            "hashlib.sha512",
            "hashes.sha512",
        ),
        "family": "Cryptographic Hash",
        "quantum_risk": "Low",
    },
    "MD5": {
        "patterns": (
            "hashlib.md5",
            "hashes.md5",
        ),
        "family": "Cryptographic Hash",
        "quantum_risk": "High",
    },
}


class CryptographicVisitor(ast.NodeVisitor):
    """Analyse Python AST nodes to identify cryptographic API calls."""

    def __init__(self):
        self.findings = []
        self.import_aliases = {}

    def visit_Import(self, node):
        """Record module imports and their aliases."""

        for alias in node.names:
            local_name = alias.asname or alias.name.split(".")[0]
            self.import_aliases[local_name] = alias.name

        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        """Record names imported directly from a module."""

        if node.module is None:
            return

        for alias in node.names:
            local_name = alias.asname or alias.name
            full_name = f"{node.module}.{alias.name}"
            self.import_aliases[local_name] = full_name

        self.generic_visit(node)

    def get_call_name(self, node):
        """Convert a function or class call into its full name."""

        if isinstance(node, ast.Name):
            name = node.id
            return self.import_aliases.get(name, name)

        if isinstance(node, ast.Attribute):
            parent = self.get_call_name(node.value)
            return f"{parent}.{node.attr}"

        return ""

    def visit_Call(self, node):
        """Inspect function and class calls."""

        call_name = self.get_call_name(node.func).lower()

        # Handle hashlib.new("sha256") and similar calls.
        if call_name.endswith("hashlib.new") and node.args:
            first_argument = node.args[0]

            if isinstance(first_argument, ast.Constant):
                if isinstance(first_argument.value, str):
                    call_name = (
                        f"hashlib.{first_argument.value.lower()}"
                    )

        for algorithm, details in ALGORITHM_PATTERNS.items():
            for pattern in details["patterns"]:
                if call_name.endswith(pattern):
                    self.findings.append(
                        AlgorithmFinding(
                            algorithm=algorithm,
                            family=details["family"],
                            quantum_risk=details["quantum_risk"],
                            evidence=call_name,
                            line=node.lineno,
                        )
                    )
                    break

        self.generic_visit(node)


def detect_algorithms(source_code: str) -> list[AlgorithmFinding]:
    """
    Detect known cryptographic algorithms used in Python source code.

    Args:
        source_code: Python source code as a string.

    Returns:
        A list of detected cryptographic algorithms.

    Raises:
        SyntaxError: If the supplied Python source is invalid.
    """

    syntax_tree = ast.parse(source_code)

    visitor = CryptographicVisitor()
    visitor.visit(syntax_tree)

    # Remove duplicate findings while preserving their order.
    unique_findings = []
    seen = set()

    for finding in visitor.findings:
        key = (
            finding.algorithm,
            finding.evidence,
            finding.line,
        )

        if key not in seen:
            seen.add(key)
            unique_findings.append(finding)

    return unique_findings