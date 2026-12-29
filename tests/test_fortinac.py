"""
Offline regression tests for FortiNAC agent output.

Input:
    The plug-in sources and simulated dependencies used by the test cases.

Output:
    Offline test cases available to unittest discovery and direct execution.
"""
from contextlib import redirect_stderr, redirect_stdout
import ast
import io
import json
from pathlib import Path
import runpy
from types import SimpleNamespace
from typing import get_args
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
FAMILY = ROOT / 'cmk_addons_plugins' / 'fortinac'
AGENT = FAMILY / 'libexec' / 'agent_fortinac'


class AgentTests(unittest.TestCase):
    """
    Exercise the special agent without reaching a FortiNAC appliance.

    Input:
        The test method selected by the unittest runner.

    Output:
        An AgentTests instance for the selected test.
    """

    def test_server_and_certificate_discovery(self):
        """
        Verify host labels, control server exclusion, resource services and certificate selection.

        Input:
            None.

        Output:
            None. Checks cluster model and HA labels, software versions, resource discovery and certificate exclusions.

        """
        api = SimpleNamespace(HostLabel=lambda key, value: (key, value), AgentSection=SimpleNamespace, CheckPlugin=SimpleNamespace,
                              Service=SimpleNamespace, Result=SimpleNamespace, Metric=SimpleNamespace,
                              State=SimpleNamespace(OK='OK', UNKNOWN='UNKNOWN'), StringTable=list, DiscoveryResult=list,
                              CheckResult=list, render=SimpleNamespace(percent=str),
                              check_levels=lambda value, **kwargs: [value])
        with patch.dict('sys.modules', {'cmk.agent_based.v2': api}):
            system = runpy.run_path(str(FAMILY / 'agent_based/fortinac_system.py'))
            certs = runpy.run_path(str(FAMILY / 'agent_based/fortinac_certificate.py'))
        software = system['agent_section_fortinac_localproperties']
        labels = dict(software.host_label_function({'productVersion': '7.6.8.1007'}))
        self.assertEqual(labels['fortinet/version'], '7.6.8')
        enrich = runpy.run_path(str(AGENT))['_add_cluster_properties']
        api_client = Mock()
        primary = {'name': 'nac.lab', 'appliance': 'FNVXCA', 'type': 'NCS_PRIMARY', 'primary': True,
                   'l3HA': False, 'slaveInControl': False, 'failoverPrimaryIpList': None}
        secondary = {'name': 'backup.lab', 'type': 'NCS_SECONDARY', 'appliance': 'FN600F'}
        for rows, mode in (([primary], 'standalone'), ([secondary, primary], 'active-passive'),
                           ([dict(primary, l3HA=True)], 'active-passive')):
            api_client.get.return_value = {'status': 'success', 'results': rows}
            properties = {'hostName': 'nac.lab', 'productVersion': '7.6.8.1007'}
            enrich(api_client, properties, 'nac.lab')
            labels = dict(software.host_label_function(properties))
            self.assertEqual(labels['fortinet/deployment'], 'virtual')
            self.assertEqual(labels['fortinet/model'], 'FNC-CAX-VM')
            self.assertEqual(labels['fortinet/ha_mode'], mode)
            self.assertEqual(labels['fortinet/version'], '7.6.8')
        api_client.get.assert_called_with('/api/v2/system/local-properties/cluster?nacServers=true&ncmServers=false')
        for appliance, model, deployment in (
            ('FNVXCA', 'FNC-CAX-VM', 'virtual'),
            ('FNVM', 'FNC-VM', 'virtual'),
            ('FNC-CAX-VM', 'FNC-CAX-VM', 'virtual'),
            ('FNC-MX-VM', 'FNC-MX-VM', 'virtual'),
            ('FN600F', 'FNC-CA-600F', 'hardware'),
            ('FNC-CA-500F', 'FNC-CA-500F', 'hardware'),
            ('FNC-M-550F', 'FNC-M-550F', 'hardware'),
            ('FN550F', 'FNC-M-550F', 'hardware'),
            ('unknown', None, None),
            (None, None, None),
        ):
            labels = dict(software.host_label_function({'appliance': appliance}))
            self.assertEqual(labels.get('fortinet/model'), model)
            self.assertEqual(labels.get('fortinet/deployment'), deployment)
        api_client.get.return_value = {'status': 'error'}
        properties = {'hostName': 'nac.lab'}
        enrich(api_client, properties, 'nac.lab')
        self.assertEqual(properties, {'hostName': 'nac.lab'})
        hardware = {'controlServer': {'cpuUsage': 1, 'memUsage': 2},
                    'applicationServer': {'cpuUsage': 95, 'memUsage': 85}}
        section = system['parse_fortinac_hardware']([[json.dumps(hardware)]])
        plugin = system['check_plugin_fortinac_server']
        for callback in (plugin.discovery_function, plugin.check_function):
            for name in ('fortinac_hardware', 'fortinac_localproperties'):
                parser = system[f'parse_{name}']
                expected = parser.__annotations__['return']
                self.assertIn(type(None), get_args(expected))
                self.assertEqual(callback.__annotations__[f'section_{name}'], expected)
        node = {'hostName': 'nac1'}
        items = [s.item for s in plugin.discovery_function(section, node)]
        self.assertEqual(items, ['nac1 / Application Server'])
        control = system['parse_fortinac_hardware']([[json.dumps({'controlServer': hardware['controlServer']})]])
        self.assertEqual(list(plugin.discovery_function(control, node)), [])
        for resource in ('cpu', 'memory'):
            self.assertEqual(len(list(system[f'discover_fortinac_{resource}'](control))), 1)
        self.assertEqual(list(plugin.discovery_function(section, None)), [])
        params = plugin.check_default_parameters
        self.assertEqual(list(plugin.check_function(items[0], params, section, node)), [95, 85])
        self.assertEqual(next(plugin.check_function(items[0], params, section, {'hostName': 'nac2'})).state,
                         'UNKNOWN')
        data = {'possibleCerts': [{'name': 'test', 'certType': 'RADIUS', 'issuedTo': 'lab',
                                  'appliedTo': 'primary', 'expiration': 1000}]}
        section = certs['parse_fortinac_certificate']([[json.dumps(data)]])
        discover = certs['discover_fortinac_certificate']
        params = {'include_cert_type': ['RADIUS'], 'include_applied_to': ['pri*']}
        self.assertEqual(next(discover(params, section)).item, 'test')
        params['exclude_issued_to'] = ['lab']
        self.assertEqual(list(discover(params, section)), [])

    def test_service_names(self):
        """
        Verify the FortiNAC prefix and system summary name across all check modules.

        Input:
            None.

        Output:
            None. Checks unique service templates and a single prefix per template.

        """
        names = [
            ast.literal_eval(node.value)
            for path in (FAMILY / 'agent_based').glob('*.py')
            for node in ast.walk(ast.parse(path.read_text()))
            if isinstance(node, ast.keyword) and node.arg == 'service_name'
        ]
        self.assertEqual(len(names), 12)
        self.assertEqual(len(set(names)), len(names))
        self.assertIn('FortiNAC System Summary', names)
        for name in names:
            self.assertTrue(name.startswith('FortiNAC '), name)
            self.assertEqual(name.count('FortiNAC '), 1, name)

    def test_device_totals(self):
        """
        Verify device collection, the FortiNAC service name and the combined history graph.

        Input:
            None.

        Output:
            None. Checks totals, graph lines, privacy, zero values and incomplete data.

        """
        agent = runpy.run_path(str(AGENT))
        self.assertIn('devices', agent['DEFAULT_SECTIONS'])
        response = {'status': 'success', 'total': 164, 'filtered': 8, 'results': [{'hostName': 'private'}],
                    'totals': {'registered': {'total': 5, 'filtered': 5}, 'rogues': {'total': 67, 'filtered': 0}}}
        with patch.object(agent['FortiNACAPI'], 'get', return_value=response) as get, redirect_stdout(io.StringIO()) as out:
            self.assertEqual(agent['main'](['--address', 'lab', '--token', 'test', '--sections', 'devices']), 0)
        get.assert_called_once_with('/api/v2/host/device-identity?start=0&count=1')
        header, raw = out.getvalue().splitlines()
        self.assertEqual(header, '<<<fortinac_devices:sep(0)>>>')
        self.assertEqual(json.loads(raw), {'registered': 5, 'rogues': 67})
        api = SimpleNamespace(HostLabel=tuple, AgentSection=SimpleNamespace, CheckPlugin=SimpleNamespace,
                              Service=SimpleNamespace, Result=SimpleNamespace, Metric=lambda n, v, **kw: (n, v),
                              State=SimpleNamespace(OK='OK', UNKNOWN='UNKNOWN'), StringTable=list,
                              DiscoveryResult=list, CheckResult=list, render=SimpleNamespace(percent=str),
                              check_levels=Mock())
        with patch.dict('sys.modules', {'cmk.agent_based.v2': api}):
            system = runpy.run_path(str(FAMILY / 'agent_based/fortinac_system.py'))
        plugin = system['check_plugin_fortinac_devices']
        section = system['agent_section_fortinac_devices'].parse_function([[raw]])
        self.assertEqual(plugin.service_name, 'FortiNAC Registered and Rogue Devices')
        self.assertEqual(len(list(plugin.discovery_function(section))), 1)
        result, registered, rogue = plugin.check_function(section)
        self.assertEqual(result.summary, 'Registered devices: 5, Rogue devices: 67')
        self.assertEqual(registered, ('fortinac_registered_devices', 5))
        self.assertEqual(rogue, ('fortinac_rogue_devices', 67))
        with patch.dict('sys.modules', {
            'cmk.graphing.v1': SimpleNamespace(Title=str),
            'cmk.graphing.v1.graphs': SimpleNamespace(Graph=SimpleNamespace),
            'cmk.graphing.v1.metrics': Mock(),
            'cmk.graphing.v1.perfometers': Mock(),
        }):
            graphs = runpy.run_path(str(FAMILY / 'graphing/fortinac.py'))
        graph = graphs['graph_fortinac_devices']
        self.assertEqual(graph.title, plugin.service_name)
        self.assertEqual(graph.simple_lines, [registered[0], rogue[0]])
        self.assertEqual(next(plugin.check_function({'registered': 0, 'rogues': 0})).state, 'OK')
        for invalid in ({'registered': 5}, {'http_status': 403}, {'registered': 0, 'rogues': -1}):
            error, = plugin.check_function(invalid)
            self.assertEqual(error.state, 'UNKNOWN')

    def test_password_store_token_and_certificate_section(self):
        """
        Verify the agent resolves a Checkmk token reference and filters certificates.

        Input:
            A simulated token and certificate API response.

        Output:
            Assertions cover authentication, section name and filtered payload.
        """
        main = runpy.run_path(str(AGENT))['main']
        args = ['--address', 'fortinac.example', '--token-id', 'token:/tmp/password-store',
                '--sections', 'certificate']
        stdout, stderr = io.StringIO(), io.StringIO()
        lookup = Mock(return_value='test-token')
        with (
            patch.dict('sys.modules', {'cmk.utils.password_store': SimpleNamespace(lookup=lookup)}),
            patch.object(main.__globals__['requests'], 'Session') as factory,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            client = factory.return_value
            client.get.return_value.ok = True
            client.get.return_value.json.return_value = {
                'status': True,
                'possibleCerts': [{'name': 'server', 'privateKey': 'excluded'}],
            }
            self.assertEqual(main(args), 0)
            self.assertEqual(client.headers.update.call_args.args[0]['Authorization'], 'Bearer test-token')
        lookup.assert_called_once_with(Path('/tmp/password-store'), 'token')
        header, payload = stdout.getvalue().splitlines()
        self.assertEqual(header, '<<<fortinac_certificate:sep(0)>>>')
        self.assertEqual(json.loads(payload)['possibleCerts'][0]['name'], 'server')
        self.assertNotIn('excluded', payload)
        self.assertEqual(stderr.getvalue(), '')


if __name__ == '__main__':
    unittest.main()
