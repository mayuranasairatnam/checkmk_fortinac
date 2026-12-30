"""
Build FortiNAC special-agent commands with Checkmk secret references.
"""
from cmk.server_side_calls.v1 import Secret, SpecialAgentCommand, SpecialAgentConfig, noop_parser


def commands(params, host_config):
    """
    Build a FortiNAC command while preserving explicit empty section selections.

    Input:
        params: FortiNAC rule parameters, including the tls choice and the API token reference.
        host_config: Checkmk host configuration.

    Output:
        Yields the command arguments for the FortiNAC special agent.

    """
    token = params.get('token')
    if not isinstance(token, Secret):
        raise TypeError('Expected a Checkmk Secret for the API token')
    address = host_config.primary_ip_config.address or host_config.name
    args = ['--address', address, '--token-id', token]
    if params.get('port') is not None:
        args.extend(['--port', str(params['port'])])
    if params.get('timeout') is not None:
        args.extend(['--timeout', str(params['timeout'])])
    if params.get("tls", "verify") == "skip":
        args.append('--no-cert-check')
    if 'sections' in params:
        args.extend(['--sections', ','.join(params['sections'])])
    yield SpecialAgentCommand(command_arguments=args)


special_agent_fortinac = SpecialAgentConfig(name='fortinac', parameter_parser=noop_parser, commands_function=commands)
