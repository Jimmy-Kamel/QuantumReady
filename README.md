# QuantumReady

An open-source platform for cryptographic discovery, quantum risk assessment and Post-Quantum Cryptography (PQC) migration verification.

## Overview

QuantumReady is a Python-based project designed to help developers and security professionals identify cryptographic algorithms used in software projects and understand their potential exposure to future quantum computing threats.

The project aims to provide a practical workflow for discovering cryptographic assets, assessing quantum-related risks, mapping dependencies and supporting the verification of post-quantum cryptography migrations.

## Project Goals

- Discover cryptographic algorithms in source code.
- Identify cryptographic assets and their locations.
- Assess potential quantum-related security risks.
- Map dependencies between cryptographic components.
- Support Post-Quantum Cryptography (PQC) migration.
- Verify migration results through testing and benchmarking.

## Development Progress

### Phase 1: Cryptographic Discovery

**Status: Completed**

The first phase implements the initial source-code discovery and cryptographic inventory functionality.

Implemented features:

- Python source-code scanning.
- AST-based cryptographic algorithm detection.
- Identification of selected asymmetric encryption algorithms, symmetric encryption algorithms and hash functions.
- Cryptographic asset inventory generation.
- JSON report export.
- Command-line interface (CLI).
- Automated unit tests.

### Supported Algorithm Detection

The current detector includes patterns for:

| Algorithm | Category |
|---|---|
| RSA | Asymmetric Encryption |
| ECC | Asymmetric Cryptography |
| ECDSA | Digital Signature |
| DSA | Digital Signature |
| AES | Symmetric Encryption |
| SHA-1 | Cryptographic Hash |
| SHA-256 | Cryptographic Hash |
| SHA-384 | Cryptographic Hash |
| SHA-512 | Cryptographic Hash |
| MD5 | Cryptographic Hash |

Detection currently relies on recognised Python API patterns. It is an initial source-code analysis tool, not a complete cryptographic security audit.

## Technology Stack

- Python
- Python Abstract Syntax Tree (AST)
- Regular Expressions
- JSON
- Unittest
- Git and GitHub

The initial discovery phase uses Python's standard library and does not require additional external packages.

## Installation

Clone the repository:

```bash
git clone https://github.com/Jimmy-Kamel/QuantumReady.git
cd QuantumReady
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Scan a directory containing Python source files:

```bash
python -m quantumready.main ./examples
```

Scan the entire project:

```bash
python -m quantumready.main .
```

Specify a custom output file:

```bash
python -m quantumready.main ./examples --output reports/inventory.json
```

The scanner analyses source code without executing the scanned Python files.

## Example Output

A successful scan produces a summary similar to:

```text
Files scanned: 1
Successfully analysed: 1
Files with errors: 0
Cryptographic assets found: 2
Total occurrences: 2

Detected algorithms:
  RSA        | High     | examples/crypto_demo.py
  SHA-256    | Low      | examples/crypto_demo.py
```

The generated JSON inventory contains information such as:

- Source file location
- Detected algorithm
- Cryptographic family
- Initial risk classification
- Evidence of detection
- Source-code line number

## Running Tests

Run the automated test suite from the project root:

```bash
python -m unittest discover -s tests -v
```

The current test suite covers algorithm detection, source scanning, inventory generation and JSON export.

**Current test status:** 11 tests passing.

## Project Structure

```text
QuantumReady/
│
├── quantumready/
│   ├── analysis/
│   │   ├── algorithm_detector.py
│   │   └── __init__.py
│   │
│   ├── discovery/
│   │   ├── source_scanner.py
│   │   ├── ssh_scanner.py
│   │   ├── tls_scanner.py
│   │   └── __init__.py
│   │
│   ├── reports/
│   │   ├── inventory.py
│   │   └── __init__.py
│   │
│   ├── main.py
│   └── __init__.py
│
├── tests/
│   ├── test_algorithm_detector.py
│   ├── test_source_scanner.py
│   └── test_inventory.py
│
├── examples/
│   └── crypto_demo.py
│
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

## Current Limitations

- The current source scanner focuses on Python files.
- Algorithm detection depends on recognised API patterns.
- Dynamic imports and runtime-generated cryptographic operations are not fully covered.
- Risk classifications are preliminary indicators, not a comprehensive quantum risk assessment.
- The project does not yet perform automated PQC migration.

## Roadmap

### Phase 1: Cryptographic Discovery
- [x] Python source-code scanner
- [x] Cryptographic algorithm detector
- [x] Cryptographic asset inventory
- [x] JSON report export
- [x] CLI integration
- [x] Automated tests

### Phase 2: Quantum Risk Assessment
- [ ] Quantum vulnerability classification
- [ ] Shor's algorithm impact analysis
- [ ] Grover's algorithm impact analysis
- [ ] Risk scoring and prioritisation

### Phase 3: Cryptographic Dependency Mapping
- [ ] Cryptographic dependency identification
- [ ] Dependency relationship mapping
- [ ] Risk propagation analysis

### Phase 4: PQC Migration Lab
- [ ] Post-Quantum Cryptography algorithm support
- [ ] Classical-to-PQC migration experiments
- [ ] Migration configuration testing

### Phase 5: Migration Verification and Benchmarking
- [ ] Migration verification
- [ ] Performance benchmarking
- [ ] Security comparison reports

### Phase 6: Dashboard and Release
- [ ] REST API
- [ ] Interactive dashboard
- [ ] Docker support
- [ ] Documentation and release preparation

## Project Vision

QuantumReady aims to develop into an open-source platform that helps organisations understand their cryptographic exposure and prepare their software systems for the transition to post-quantum cryptography.

## License

This project is licensed under the terms of the MIT License.