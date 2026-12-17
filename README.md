
# QuantumReady

A source-available Python platform for cryptographic discovery, quantum risk assessment, cryptographic dependency analysis, and Post-Quantum Cryptography (PQC) migration research.
## Overview

QuantumReady helps developers and security professionals understand how cryptography is used across a software project and assess its exposure to potential future quantum computing threats.

The project analyses Python source code to identify cryptographic algorithms, map their usage across functions and modules, examine dependency relationships, and propagate quantum-related risk through the project.

It also includes an initial Post-Quantum Cryptography (PQC) migration laboratory with a NIST algorithm registry and a cryptographic backend based on Open Quantum Safe's `liboqs-python`.

QuantumReady is an experimental security engineering project. It is intended for research, analysis, and migration testing rather than production cryptographic deployment.

## Key Features

### 1. Cryptographic Discovery

- Python source-code scanning.
- AST-based cryptographic algorithm detection.
- Identification of selected asymmetric, symmetric, and hash algorithms.
- Cryptographic asset inventory generation.
- Source-code location and line-number tracking.
- JSON inventory export.
- Command-line interface (CLI).

### 2. Quantum Risk Assessment

- Identification of cryptographic algorithms affected by quantum computing threats.
- Shor's algorithm impact analysis.
- Grover's algorithm impact analysis.
- Initial quantum risk classification.
- Risk propagation through project dependencies.
- Identification of affected callers and dependent components.

### 3. Cryptographic Dependency Analysis

- Function and class discovery.
- Cryptographic usage mapping.
- Function and method call resolution.
- Python module and import discovery.
- Cross-file function and method resolution.
- Project-wide dependency graph generation.
- Cryptographic asset-to-code mapping.
- Project dependency and risk reporting.

### 4. PQC Migration Lab

The PQC Migration Lab provides an initial foundation for experimenting with post-quantum cryptographic algorithms.

Implemented components:

- NIST PQC algorithm registry.
- PQC algorithm and parameter-set data models.
- Algorithm lookup by name.
- Open Quantum Safe cryptographic backend adapter.
- KEM key generation, encapsulation, and decapsulation.
- Digital signature key generation, signing, and verification.
- Backend validation and automated tests.
- Contextual classical-to-PQC algorithm mapping.
- PQC migration configuration and parameter-set resolution.
- Automated KEM migration testing.
- Automated digital signature migration testing.

The registry currently includes the following NIST standards:

| Algorithm | Standard | Cryptographic primitive |
|---|---|---|
| ML-KEM | FIPS 203 | Key Encapsulation Mechanism |
| ML-DSA | FIPS 204 | Digital Signature |
| SLH-DSA | FIPS 205 | Digital Signature |

The backend has been functionally tested with ML-KEM-768 and ML-DSA-65.

Classical-to-PQC mapping, migration configuration, and functional migration testing are implemented. The lab tests selected KEM and digital signature mechanisms using the Open Quantum Safe backend.

## Technology Stack

- Python
- Python Abstract Syntax Tree (AST)
- Regular Expressions
- JSON
- Unittest
- Git and GitHub
- Open Quantum Safe (liboqs-python)
- NIST Post-Quantum Cryptography standards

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

Activate the environment on Windows CMD:

```cmd
.venv\Scripts\activate.bat
```

Activate the environment on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### PQC Backend Setup

The PQC backend uses `liboqs-python`.

Install the Python wrapper:

```bash
python -m pip install liboqs-python==0.16.0.2
```

The wrapper requires the native `liboqs` library. If it is not already available, the first import may download and build it automatically.

This process requires Git, CMake, and a supported C compiler. On Windows, Visual Studio Build Tools with the C++ development tools and Windows SDK are required.

The PQC backend is optional for working with the discovery and analysis components.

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

## Running Tests

Run the complete automated test suite from the project root:

```bash
python -m unittest discover -s tests -v
```

The latest recorded full test run completed with:

**136 tests passed.**

The test suite covers:

- Cryptographic algorithm detection.
- Source-code scanning.
- Cryptographic inventory generation.
- Dependency and import analysis.
- Cross-file call resolution.
- Project dependency graph generation.
- Quantum risk assessment and propagation.
- Project report generation.
- PQC data models and registry.
- PQC backend validation and integration tests.

PQC integration tests require the `liboqs-python` backend. They are skipped when the library is unavailable.

## Project Structure

```text
QuantumReady/
│
├── quantumready/
│   ├── analysis/
│   │   ├── algorithm_detector.py
│   │   ├── crypto_dependency_mapper.py
│   │   ├── dependency_analyzer.py
│   │   ├── dependency_graph.py
│   │   ├── project_call_resolver.py
│   │   ├── project_dependency_graph.py
│   │   ├── project_imports.py
│   │   ├── quantum_risk.py
│   │   └── quantum_risk_propagation.py
│   │
│   ├── discovery/
│   │   ├── source_scanner.py
│   │   ├── ssh_scanner.py
│   │   └── tls_scanner.py
│   │
│   ├── pqc/
│   │   ├── backend.py
│   │   ├── models.py
│   │   └── registry.py
│   │
│   ├── reports/
│   │   ├── inventory.py
│   │   └── project_report.py
│   │
│   └── main.py
│
├── tests/
├── examples/
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

## Current Limitations

- Source-code analysis currently focuses on Python projects.
- Cryptographic detection depends on recognised API patterns.
- Dynamic imports and runtime-generated cryptographic operations are not fully covered.
- Quantum risk classifications are analytical indicators, not a complete security assessment.
- The PQC backend is intended for experimentation and research. It is not a production-ready cryptographic deployment solution.
- Automated source-code transformation from classical cryptography to PQC has not yet been implemented.
- Performance benchmarking and migration comparison reporting remain future development tasks.

## Development Roadmap

### Phase 1: Cryptographic Discovery

- [x] Python source-code scanning
- [x] Cryptographic algorithm detection
- [x] Cryptographic asset inventory
- [x] JSON report export
- [x] CLI integration
- [x] Automated tests

### Phase 2: Quantum Risk Assessment

- [x] Quantum vulnerability classification
- [x] Shor's algorithm impact analysis
- [x] Grover's algorithm impact analysis
- [x] Risk assessment
- [x] Risk propagation

### Phase 3: Cryptographic Dependency Mapping

- [x] Function and class discovery
- [x] Cryptographic usage mapping
- [x] Function call resolution
- [x] Module and import discovery
- [x] Cross-file dependency resolution
- [x] Project-wide dependency graph
- [x] Cryptographic asset-to-code mapping
- [x] Project report integration

### Phase 4: PQC Migration Lab

- [x] 4.1 PQC algorithm registry
- [x] 4.2 PQC cryptographic backend
- [x] 4.3 Classical-to-PQC mapping
- [x] 4.4 Migration configuration
- [x] 4.5 Migration testing
- [ ] 4.6 Migration report integration

### Phase 5: Migration Verification and Benchmarking

- [ ] Migration verification
- [ ] Performance benchmarking
- [ ] Classical and PQC performance comparison
- [ ] Security comparison reports

### Phase 6: Dashboard and Release

- [ ] REST API
- [ ] Interactive dashboard
- [ ] Docker support
- [ ] Documentation improvements
- [ ] Release preparation

## Project Vision

QuantumReady aims to provide a practical framework for understanding cryptographic exposure, assessing quantum-related risks, analysing software dependencies, and preparing applications for the transition to post-quantum cryptography.

The long-term goal is to connect cryptographic discovery and risk assessment with structured PQC migration planning and verification.

## Licensing

QuantumReady is licensed under the PolyForm Noncommercial License 1.0.0.

QuantumReady is source-available software, not an OSI-approved open-source project.

The licence permits any noncommercial purpose. It also expressly permits use by charitable organisations, educational institutions, public research organisations, public safety or health organisations, environmental protection organisations, and government institutions, regardless of their funding sources or funding obligations.

The licence does not grant general permission for commercial use. Use of QuantumReady for commercial purposes, including use within commercial business operations, requires separate permission from the copyright holder, unless the use falls within an express permission in the PolyForm Noncommercial License. Whether a particular use is commercial depends on its purpose and circumstances, not simply on the user's legal form.

For commercial licensing enquiries, please contact the project author through the QuantumReady GitHub repository.

Third-party dependencies remain subject to their respective licences. Users should review the licence terms of each dependency separately.

Versions published under the MIT License before this licensing change remain available under their original MIT terms.
