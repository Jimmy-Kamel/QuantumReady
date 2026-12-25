"""Assess functional compatibility for classical-to-PQC migration."""

from quantumready.pqc.equivalence_models import (
    CryptographicEquivalenceResult,
    EquivalenceCheckResult,
    EquivalenceCheckStatus,
    EquivalenceStatus,
)
from quantumready.pqc.mapping_models import (
    CryptographicPurpose,
    MappingStatus,
)
from quantumready.pqc.mapping_rules import map_classical_to_pqc
from quantumready.pqc.models import CryptographicPrimitive
from quantumready.pqc.registry import (
    get_pqc_algorithm,
    list_pqc_algorithms,
)


def _resolve_registered_algorithm(name):
    """Resolve a registered algorithm or one of its parameter sets."""

    if not isinstance(name, str):
        raise TypeError("PQC algorithm name must be a string.")

    normalised_name = name.strip().upper()

    if not normalised_name:
        raise ValueError("PQC algorithm name cannot be empty.")

    try:
        algorithm = get_pqc_algorithm(normalised_name)
        return algorithm, algorithm.name
    except KeyError:
        pass

    for algorithm in list_pqc_algorithms():
        for parameter_set in algorithm.parameter_sets:
            if parameter_set.name.upper() == normalised_name:
                return algorithm, parameter_set.name

    raise KeyError(
        f"PQC algorithm or parameter set '{name}' is not registered."
    )


def _check_purpose_compatibility(mapping, pqc_algorithm_name):
    """Check whether the selected PQC algorithm is recommended by mapping."""

    if mapping.status == MappingStatus.CONTEXT_REQUIRED:
        return EquivalenceCheckResult(
            check_name="Purpose Compatibility",
            status=EquivalenceCheckStatus.CONTEXT_REQUIRED,
            message=mapping.rationale,
        )

    if mapping.status == MappingStatus.NO_DIRECT_EQUIVALENT:
        return EquivalenceCheckResult(
            check_name="Purpose Compatibility",
            status=EquivalenceCheckStatus.FAILED,
            message=mapping.rationale,
        )

    recommended = {
        name.upper() for name in mapping.recommended_algorithms
    }

    if pqc_algorithm_name.upper() in recommended:
        return EquivalenceCheckResult(
            check_name="Purpose Compatibility",
            status=EquivalenceCheckStatus.PASSED,
            message=(
                f"{pqc_algorithm_name} is among the PQC algorithms "
                "recommended for the specified cryptographic purpose."
            ),
        )

    return EquivalenceCheckResult(
        check_name="Purpose Compatibility",
        status=EquivalenceCheckStatus.FAILED,
        message=(
            f"{pqc_algorithm_name} is not recommended by the current "
            f"mapping rules for {mapping.classical_algorithm} "
            f"used for {mapping.purpose.value}."
        ),
    )


def _check_operation_compatibility(algorithm, purpose):
    """Check whether the PQC primitive supports the required operation."""

    expected_primitives = {
        CryptographicPurpose.KEY_ESTABLISHMENT:
            CryptographicPrimitive.KEM,
        CryptographicPurpose.DIGITAL_SIGNATURE:
            CryptographicPrimitive.DIGITAL_SIGNATURE,
    }

    expected_primitive = expected_primitives.get(purpose)

    if expected_primitive is None:
        return EquivalenceCheckResult(
            check_name="Operation Compatibility",
            status=EquivalenceCheckStatus.CONTEXT_REQUIRED,
            message=(
                "The current PQC registry does not provide enough "
                "information to assess this operation."
            ),
        )

    if algorithm.primitive == expected_primitive:
        return EquivalenceCheckResult(
            check_name="Operation Compatibility",
            status=EquivalenceCheckStatus.PASSED,
            message=(
                f"{algorithm.name} supports the required "
                f"{purpose.value} operation through its registered "
                f"{algorithm.primitive.value} primitive."
            ),
        )

    return EquivalenceCheckResult(
        check_name="Operation Compatibility",
        status=EquivalenceCheckStatus.FAILED,
        message=(
            f"{algorithm.name} uses the {algorithm.primitive.value} "
            f"primitive, which does not match the required "
            f"{purpose.value} operation."
        ),
    )


def _determine_overall_status(checks):
    """Determine the overall status from individual check results."""

    statuses = {check.status for check in checks}

    if EquivalenceCheckStatus.FAILED in statuses:
        return EquivalenceStatus.INCOMPATIBLE

    if EquivalenceCheckStatus.CONTEXT_REQUIRED in statuses:
        if EquivalenceCheckStatus.PASSED in statuses:
            return EquivalenceStatus.PARTIALLY_COMPATIBLE

        return EquivalenceStatus.CONTEXT_REQUIRED

    return EquivalenceStatus.COMPATIBLE


def assess_migration_compatibility(
    classical_algorithm,
    pqc_algorithm,
    purpose,
):
    """Assess functional compatibility for a proposed PQC migration.

    The assessment does not establish mathematical or security equivalence.
    """

    mapping = map_classical_to_pqc(
        classical_algorithm,
        purpose,
    )

    algorithm, selected_name = _resolve_registered_algorithm(
        pqc_algorithm
    )

    checks = (
        _check_purpose_compatibility(
            mapping,
            algorithm.name,
        ),
        _check_operation_compatibility(
            algorithm,
            purpose,
        ),
        EquivalenceCheckResult(
            check_name="Security Requirements",
            status=EquivalenceCheckStatus.CONTEXT_REQUIRED,
            message=(
                "Security requirements, threat model, and required "
                "security strength must be assessed separately."
            ),
        ),
        EquivalenceCheckResult(
            check_name="Interface Compatibility",
            status=EquivalenceCheckStatus.CONTEXT_REQUIRED,
            message=(
                "Application interfaces, protocol requirements, "
                "and integration dependencies have not been assessed."
            ),
        ),
        EquivalenceCheckResult(
            check_name="Migration Constraints",
            status=EquivalenceCheckStatus.CONTEXT_REQUIRED,
            message=(
                "Deployment environment, performance constraints, "
                "and migration dependencies require additional context."
            ),
        ),
    )

    limitations = tuple(
        check.message
        for check in checks
        if check.status == EquivalenceCheckStatus.CONTEXT_REQUIRED
    )

    return CryptographicEquivalenceResult(
        classical_algorithm=mapping.classical_algorithm,
        pqc_algorithm=selected_name,
        purpose=purpose,
        status=_determine_overall_status(checks),
        checks=checks,
        limitations=limitations,
    )