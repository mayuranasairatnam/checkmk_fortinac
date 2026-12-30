#!/usr/bin/env python3
"""
Configuration ruleset for the FortiNAC special agent.
"""

from cmk.rulesets.v1 import Help, Title
from cmk.rulesets.v1.form_specs import (
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    MultipleChoice,
    MultipleChoiceElement,
    Password,
    SingleChoice,
    SingleChoiceElement,
    migrate_to_password,
    validators,
)
from cmk.rulesets.v1.rule_specs import SpecialAgent, Topic


def _migrate_sections(value):
    """
    Remove automatic integrations from saved section selections.

    Input:
        value: Stored special agent rule.

    Output:
        Rule with only selectable sections, preserving other settings.

    """
    if not isinstance(value, dict) or not isinstance(value.get("sections"), list):
        return value
    return {**value, "sections": [key for key in value["sections"] if key not in ("entra_id", "mdm")]}


def _parameter_form() -> Dictionary:
    """
    Configure FortiNAC TLS verification and selectable sections alongside automatic integration checks.

    Input:
        None.

    Output:
        Dictionary form using the current tls key and validation rules.

    """
    return Dictionary(
        migrate=_migrate_sections,
        title=Title("FortiNAC via REST API"),
        help_text=Help(
            "Requests data from the FortiNAC REST API v2 using an API bearer token. "
            "Create a REST API admin user in the FortiNAC GUI (System > Admin Users) "
            "with API access enabled and use its generated token here."
        ),
        elements={
            "token": DictElement(
                required=True,
                parameter_form=Password(
                    title=Title("API bearer token"),
                    help_text=Help("The API token generated for the REST API admin user."),
                    migrate=migrate_to_password,
                ),
            ),
            "port": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("TCP port"),
                    prefill=DefaultValue(8443),
                    custom_validate=(validators.NetworkPort(),),
                ),
            ),
            "tls": DictElement(parameter_form=SingleChoice(
                title=Title("TLS certificate verification"),
                elements=[
                    SingleChoiceElement(name="verify", title=Title("Verify certificate")),
                    SingleChoiceElement(name="skip", title=Title("Skip certificate verification")),
                ],
                prefill=DefaultValue("verify"),
            )),
            "timeout": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Request timeout"),
                    unit_symbol="seconds",
                    prefill=DefaultValue(30),
                    custom_validate=(validators.NumberInRange(min_value=1),),
                ),
            ),
            "sections": DictElement(
                required=False,
                parameter_form=MultipleChoice(
                    title=Title("Sections to query"),
                    help_text=Help("Entra ID, MDM and device management connectors are always queried."),
                    elements=[
                        MultipleChoiceElement(name="license", title=Title("License usage")),
                        MultipleChoiceElement(
                            name="license_management", title=Title("License entitlements")
                        ),
                        MultipleChoiceElement(
                            name="localproperties",
                            title=Title("System summary and software version"),
                        ),
                        MultipleChoiceElement(
                            name="hardware",
                            title=Title("CPU, memory and disk utilization"),
                        ),
                        MultipleChoiceElement(name="devices", title=Title("Registered and rogue devices")),
                        MultipleChoiceElement(name="certificate", title=Title("Certificate")),
                    ],
                    prefill=DefaultValue(
                        [
                            "license",
                            "license_management",
                            "localproperties",
                            "hardware",
                            "devices",
                            "certificate",
                        ]
                    ),
                ),
            ),
        },
    )


rule_spec_fortinac = SpecialAgent(
    name="fortinac",
    title=Title("FortiNAC"),
    topic=Topic.NETWORKING,
    parameter_form=_parameter_form,
)
