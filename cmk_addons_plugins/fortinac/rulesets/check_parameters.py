#!/usr/bin/env python3
"""
Check parameter rulesets for the FortiNAC plugin.
"""

from cmk.rulesets.v1 import Help, Title
from cmk.rulesets.v1.form_specs import (
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    LevelDirection,
    List,
    Percentage,
    String,
    SimpleLevels,
    TimeMagnitude,
    TimeSpan,
)
from cmk.rulesets.v1.rule_specs import (
    CheckParameters,
    Topic,
    DiscoveryParameters,
    HostAndItemCondition,
    HostCondition,
)


def _license_form() -> Dictionary:
    """
    Build the Checkmk configuration form for license.

    Input:
        None.

    Output:
        Dictionary form specification with defaults and validation rules.

    """
    return Dictionary(
        elements={
            "levels": DictElement(
                required=True,
                parameter_form=SimpleLevels[float](
                    title=Title("Levels on used licenses"),
                    form_spec_template=Percentage(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue((80.0, 90.0)),
                ),
            ),
        },
    )


rule_spec_fortinac_license = CheckParameters(
    name="fortinac_license",
    title=Title("FortiNAC license usage"),
    topic=Topic.NETWORKING,
    parameter_form=_license_form,
    condition=HostCondition(),
)


def _usage_form(title: Title, warn: float, crit: float) -> Dictionary:
    """
    Build the Checkmk configuration form for usage.

    Input:
        title: Title displayed in the configuration form.
        warn: Default warning threshold.
        crit: Default critical threshold.

    Output:
        Dictionary form specification with defaults and validation rules.

    """
    return Dictionary(
        elements={
            "levels": DictElement(
                required=True,
                parameter_form=SimpleLevels[float](
                    title=title,
                    form_spec_template=Percentage(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue((warn, crit)),
                ),
            ),
        },
    )


def _server_form() -> Dictionary:
    """
    Configure resource thresholds for individual FortiNAC servers.

    Input:
        None.

    Output:
        Dictionary form for CPU and memory utilization.

    """
    return Dictionary(elements={
        key: DictElement(required=True, parameter_form=SimpleLevels[float](
            title=Title(label),
            form_spec_template=Percentage(),
            level_direction=LevelDirection.UPPER,
            prefill_fixed_levels=DefaultValue(levels),
        ))
        for key, label, levels in (
            ("cpu", "CPU utilization", (80.0, 90.0)),
            ("memory", "Memory usage", (85.0, 95.0)),
        )
    })


rule_spec_fortinac_server = CheckParameters(
    name="fortinac_server",
    title=Title("FortiNAC server resources"),
    topic=Topic.NETWORKING,
    parameter_form=_server_form,
    condition=HostAndItemCondition(item_title=Title("Node name and server role")),
)


rule_spec_fortinac_cpu = CheckParameters(
    name="fortinac_cpu",
    title=Title("FortiNAC CPU utilization"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _usage_form(Title("Levels on CPU utilization"), 80.0, 90.0),
    condition=HostCondition(),
)


rule_spec_fortinac_memory = CheckParameters(
    name="fortinac_memory",
    title=Title("FortiNAC memory usage"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _usage_form(Title("Levels on memory usage"), 85.0, 95.0),
    condition=HostCondition(),
)


rule_spec_fortinac_disk = CheckParameters(
    name="fortinac_disk",
    title=Title("FortiNAC disk usage"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _usage_form(Title("Levels on disk usage"), 85.0, 95.0),
    condition=HostAndItemCondition(item_title=Title("Disk")),
)


def _expiry_form(what: Title, warn: int, crit: int) -> Dictionary:
    """
    Build the Checkmk configuration form for expiry.

    Input:
        what: Label for the resource or expiry being configured.
        warn: Default warning threshold.
        crit: Default critical threshold.

    Output:
        Dictionary form specification with defaults and validation rules.

    """
    return Dictionary(
        elements={
            "expiry": DictElement(
                required=True,
                parameter_form=SimpleLevels[int](
                    title=what,
                    form_spec_template=Integer(unit_symbol="days"),
                    level_direction=LevelDirection.LOWER,
                    prefill_fixed_levels=DefaultValue((warn, crit)),
                ),
            ),
        },
    )


rule_spec_fortinac_certificate = CheckParameters(
    name="fortinac_certificate",
    title=Title("FortiNAC certificate expiry"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _expiry_form(Title("Lower levels on remaining lifetime"), 30, 7),
    condition=HostAndItemCondition(item_title=Title("Certificate")),
)


rule_spec_fortinac_license_management = CheckParameters(
    name="fortinac_license_management",
    title=Title("FortiNAC license entitlement expiry"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _expiry_form(
        Title("Lower levels on remaining entitlement lifetime"), 30, 7
    ),
    condition=HostCondition(),
)


rule_spec_fortinac_license_expiry = CheckParameters(
    name="fortinac_license_expiry",
    title=Title("FortiNAC license/support contract expiry"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _expiry_form(Title("Lower levels on remaining contract lifetime"), 60, 30),
    condition=HostCondition(),
)


def _entra_id_form() -> Dictionary:
    """
    Build the Checkmk configuration form for entra id.

    Input:
        None.

    Output:
        Dictionary form specification with defaults and validation rules.

    """
    return Dictionary(
        help_text=Help(
            "Levels on the age of the last successful synchronization of the Microsoft "
            "Entra ID remote groups."
        ),
        elements={
            "sync_age": DictElement(
                required=False,
                parameter_form=SimpleLevels[float](
                    title=Title("Upper levels on last sync age"),
                    form_spec_template=TimeSpan(
                        displayed_magnitudes=[TimeMagnitude.DAY, TimeMagnitude.HOUR]
                    ),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue((86400.0, 172800.0)),
                ),
            ),
        },
    )


rule_spec_fortinac_entra_id = CheckParameters(
    name="fortinac_entra_id",
    title=Title("FortiNAC Microsoft Entra ID remote groups"),
    topic=Topic.NETWORKING,
    parameter_form=_entra_id_form,
    condition=HostCondition(),
)


def _mdm_form() -> Dictionary:
    """
    Build the Checkmk configuration form for MDM.

    Input:
        None.

    Output:
        Dictionary form specification with defaults and validation rules.

    """
    return Dictionary(
        help_text=Help(
            "Levels on the age of the last successful poll of the MDM integrations."
        ),
        elements={
            "sync_age": DictElement(
                required=False,
                parameter_form=SimpleLevels[float](
                    title=Title("Upper levels on last successful poll age"),
                    form_spec_template=TimeSpan(
                        displayed_magnitudes=[TimeMagnitude.DAY, TimeMagnitude.HOUR]
                    ),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue((86400.0, 172800.0)),
                ),
            ),
        },
    )


rule_spec_fortinac_mdm = CheckParameters(
    name="fortinac_mdm",
    title=Title("FortiNAC MDM integrations"),
    topic=Topic.NETWORKING,
    parameter_form=_mdm_form,
    condition=HostAndItemCondition(item_title=Title("MDM integration type and name")),
)


def _form_certificate_discovery() -> Dictionary:
    """
    Build discovery filters for certificate metadata.

    Input:
        None.

    Output:
        Dictionary form with optional inclusion and exclusion patterns.

    """
    fields = {
        "cert_type": "Certificate type",
        "issued_to": "Issued to",
        "applied_to": "Applied to",
    }
    return Dictionary(elements={
        f"{mode}_{key}": DictElement(parameter_form=List(
            title=Title(f"{mode.capitalize()} by {label.lower()}"),
            help_text=Help("Case-sensitive patterns support * and ?. Exclusions take precedence."),
            element_template=String(),
            editable_order=False,
        ))
        for key, label in fields.items()
        for mode in ("include", "exclude")
    })


rule_spec_fortinac_certificate_discovery = DiscoveryParameters(
    name="fortinac_certificate_discovery",
    title=Title("FortiNAC certificate discovery"),
    topic=Topic.NETWORKING,
    parameter_form=_form_certificate_discovery,
)
