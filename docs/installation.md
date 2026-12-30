# Installation and configuration

[← README](../README.md) · [Authentication](authentication.md) · [Monitoring](monitoring.md) · [Development](development.md)

## Requirements

- Checkmk **2.4 or 2.5** with `requests` and `urllib3`.
- HTTPS access to FortiNAC. Under **System → Admin Users**, select an administrator
  with API access and generate a bearer token.

## Install the package

Disable the legacy FortiNAC package first if enabled.

Add and enable `check_fortinac-1.0.1.mkp` in **Setup → Maintenance → Extension packages**, or run these commands as the Checkmk site user.

```sh
mkp add check_fortinac-1.0.1.mkp
mkp enable check_fortinac 1.0.1
```

## Configure the host and rule

Create a host with the FortiNAC address and configured API integrations as
its data source. Restrict a **FortiNAC** rule to the host. Select the bearer
token from the Checkmk password store or enter it in the rule.

## Connection settings

The HTTPS port defaults to 8443 and the request timeout to 30 seconds.
Use a certificate
trusted by the site. License usage, entitlements, software, hardware,
device totals and certificates are selected by default. The agent always queries
Microsoft Entra ID, MDM and device management connectors, including for existing rules. Run service discovery
after upgrading. No additional rule selection is required.

## Discover and check services

Save the rule and activate changes. Run service discovery, accept the expected
services and activate changes again. Verify that the selected sections return data.

For a standalone check, pipe a token into the agent with `--token-stdin`. The
Checkmk rule passes a password-store reference and the agent resolves it at
runtime.

## Existing rules and services

Run service discovery and accept **FortiNAC System Version** after upgrading.
The existing **FortiNAC System Summary** keeps its check ID and displays
identity and HA information. Both use the same local properties selection.

MDM and device management service names now include the connector type.
Run service discovery, accept the new services and remove their old names
when marked as vanished. Review service filters and item-specific threshold
rules before activating changes. For example, `FortiNAC FortiEdge Cloud`
becomes `FortiNAC FortiLAN FortiEdge Cloud`.

When upgrading to 1.0.1, keep the existing rule. The two integration options
no longer appear under **Sections to query**. Other selections are preserved.
Run service discovery and accept the new services. If an expected service is
missing, check the [discovery requirements](monitoring.md#deployment-and-feature-support)
and [API permissions](authentication.md#troubleshooting).

The legacy package and the new `check_fortinac` package install
the same FortiNAC plug-in paths. Disable the old package before enabling the new
one. The `fortinac` special-agent rule, check IDs and metric IDs are preserved.

All service names start with **FortiNAC**. **Systeminfo** becomes
**FortiNAC System Summary**. Run service discovery, accept the renamed services,
remove their vanished predecessors, review rules matching service names and activate changes.

## TLS certificate verification

The `tls` rule defaults to **Verify certificate** (`verify`). Select
**Skip certificate verification** (`skip`) only on a trusted test network.
