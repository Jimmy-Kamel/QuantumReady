"""Build and validate PQC migration configurations."""

from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import MappingStatus
from quantumready.pqc.mapping_rules import map_classical_to_pqc
from quantumready.pqc.resolver import resolve_pqc_parameter_set


def build_pqc_migration_configuration(
    classical_algorithm,
    purpose,
    pqc_algorithm,
    parameter_set,
    backend=None,
):
    """Build a migration configuration after validating its selections."""

    mapping = map_classical_to_pqc(
        classical_algorithm,
        purpose,
    )

    if mapping.status != MappingStatus.MAPPED:
        raise ValueError(
            f"Classical algorithm cannot be mapped to PQC: "
            f"{mapping.rationale}"
        )

    if pqc_algorithm not in mapping.recommended_algorithms:
        raise ValueError(
            f"PQC algorithm '{pqc_algorithm}' is not among the "
            f"recommended options for '{mapping.classical_algorithm}'."
        )

    resolution = resolve_pqc_parameter_set(
        pqc_algorithm,
        parameter_set,
        backend=backend,
    )

    return PQCMigrationConfiguration(
        classical_algorithm=mapping.classical_algorithm,
        purpose=mapping.purpose,
        pqc_algorithm=resolution.algorithm_name,
        parameter_set=resolution.parameter_set_name,
        resolution=resolution,
    )