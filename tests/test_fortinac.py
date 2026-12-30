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

    def test_system_summary(self):
        """
        Verify independent discovery, FortiNAC hostname precedence and HA peer identification.

        Input:
            None.

        Output:
            None. Checks identity, model, HA mode, version and detail-only fields.

        """
        api = Mock(Result=SimpleNamespace)
        with patch.dict('sys.modules', {'cmk.agent_based.v2': api}):
            module = runpy.run_path(str(FAMILY / 'agent_based/fortinac_system.py'))
        check = module['check_fortinac_software']
        data = {'productVersion': '7.6.8.1007', 'productBuildLabel': 'GA', 'apiVersion': '2'}
        self.assertEqual(list(module['discover_fortinac_software'](data)), [])
        self.assertEqual(len(list(module['discover_fortinac_version'](data))), 1)
        result, = module['check_fortinac_version'](data)
        self.assertEqual(result.summary, 'Version: 7.6.8.1007 GA')
        client = Mock()
        client.get.return_value = {'status': 'success', 'results': [
            {'name': 'peer', 'type': 'NCS_SECONDARY', 'serialNumber': 'OTHER'},
            {'name': 'nac.lab', 'type': 'NCS_PRIMARY', 'appliance': 'FNVXCA', 'serialNumber': 'LOCAL'},
        ]}
        enrich = runpy.run_path(str(AGENT))['_add_cluster_properties']
        data['hostName'] = 'system-name'
        enrich(client, data, 'nac.lab')
        result, = check(data)
        self.assertEqual(result.summary, 'Hostname: system-name, Platform Model: FNC-CAX-VM, SN: LOCAL, '
                         'HA: Active-Passive, HA SN: OTHER')
        self.assertIn('Deployment: virtual', result.details)
        self.assertIn('Node type: NCS_PRIMARY', result.details)
        self.assertIn('API version: 2', result.details)
        self.assertIn('HA peer serial number: OTHER', result.details)
        self.assertNotIn('nac.lab', result.details)
        standalone = {'appliance': 'FNVXCA'}
        client.get.return_value = {'status': 'success', 'results': []}
        enrich(client, standalone, 'checkmk-alias')
        self.assertEqual(len(list(module['discover_fortinac_software'](standalone))), 1)
        self.assertEqual(list(module['discover_fortinac_version'](standalone)), [])
        self.assertEqual(next(check(standalone)).summary, 'Platform Model: FNC-CAX-VM')

    def test_service_names(self):
        """
        Verify the FortiNAC prefix and separate system summary and version services.

        Input:
            None.

        Output:
            None. Checks the shared integration template and single prefix per service.

        """
        names = [
            ast.literal_eval(node.value)
            for path in (FAMILY / 'agent_based').glob('*.py')
            for node in ast.walk(ast.parse(path.read_text()))
            if isinstance(node, ast.keyword) and node.arg == 'service_name'
        ]
        self.assertEqual(len(names), 14)
        self.assertEqual(names.count('FortiNAC %s'), 2)
        self.assertEqual(len(set(names)), 13)
        self.assertIn('FortiNAC System Summary', names)
        self.assertIn('FortiNAC System Version', names)
        for name in names:
            self.assertTrue(name.startswith('FortiNAC '), name)
            self.assertEqual(name.count('FortiNAC '), 1, name)

    def test_automatic_integrations(self):
        """
        Verify independent Entra ID and MDM collection when no device connectors respond.

        Input:
            None.

        Output:
            None. Checks endpoint calls, filtered output and nonfatal failures.

        """
        agent = runpy.run_path(str(AGENT))
        args = ['--address', 'lab', '--token', 'test']
        entra = {'results': [{'type': 0, 'name': 'ldap'}, {'type': 1, 'name': 'cloud'}]}
        mdm = {'results': [{'name': 'mobile', 'password': 'private'}]}
        for extra in ([], ['--sections', 'license'], ['--sections', 'entra_id,mdm']):
            with patch.object(agent['FortiNACAPI'], 'get') as get, redirect_stdout(io.StringIO()) as out:
                get.side_effect = lambda path: {
                    '/api/v2/system/remote-group': entra,
                    '/api/v2/settings/integration/mdm': mdm,
                }.get(path, {})
                self.assertEqual(agent['main'](args + extra), 0)
                for key in ('entra_id', 'mdm'):
                    self.assertEqual(out.getvalue().count(f'<<<fortinac_{key}:'), 1)
                self.assertNotIn('ldap', out.getvalue())
                self.assertNotIn('private', out.getvalue())
        for responses, expected in (
            ([{'results': [{'type': 0}]}, {'results': []}], []),
            ([None, {'results': [{}]}], []),
            ([agent['FortiNACHTTPError'](403, 'Forbidden'), mdm], ['mdm']),
            ([entra, agent['requests'].Timeout()], ['entra_id']),
        ):
            with patch.object(agent['FortiNACAPI'], 'get', side_effect=[*responses, {}]), redirect_stdout(io.StringIO()) as out:
                self.assertEqual(agent['main'](args + ['--sections', '']), 0)
                self.assertEqual(out.getvalue().splitlines()[::2],
                                 [f'<<<fortinac_{key}:sep(0)>>>' for key in expected])

    def test_integration_discovery(self):
        """
        Verify discovery with current data and legacy HTTP error sections.

        Input:
            None.

        Output:
            None. Checks that each configured integration yields exactly one service.

        """
        api = Mock(State=SimpleNamespace(OK=0, WARN=1, CRIT=2, UNKNOWN=3))
        with patch.dict('sys.modules', {'cmk.agent_based.v2': api}):
            for key, module, record in (
                ('entra_id', 'remotegroup', {'type': 1, 'name': 'cloud'}),
                ('mdm', 'mdm', {'name': 'mobile'}),
            ):
                check = runpy.run_path(str(FAMILY / f'agent_based/fortinac_{module}.py'))
                parse = check[f'parse_fortinac_{key}']
                discover = check[f'discover_fortinac_{key}']
                for payload in ({'configured': False, 'http_status': 404}, {'results': []}):
                    self.assertEqual(list(discover(parse([[json.dumps(payload)]]))), [])
                section = parse([[json.dumps({'results': [record]})]])
                self.assertEqual(len(list(discover(section))), 1)

    def test_device_management(self):
        """
        Verify device management type labels, collection, sanitization and poll evaluation.

        Input:
            None.

        Output:
            None. Verifies detail-only metadata, visible warnings, age thresholds and secret removal.

        """
        agent = runpy.run_path(str(AGENT))
        timestamp = '2026-12-30T22:42:12.000+00:00'
        row = dict(name='FortiEdge Cloud', enabled=True, pollInterval=3600, apiType='FortiLAN',
                   apiVersion='1', authType='API', networks='Breitenbach,Combined', lastPoll=timestamp,
                   lastSuccessfulPoll=timestamp, accessToken='private', refreshToken='private',
                   cloudDeviceCLICredentials=['private'], clientID='private')
        pages = [{}, {}, {'total': 2, 'results': [dict(row, dbid=1)]},
                 {'results': [dict(row, dbid=2, name='Lab', enabled=False)]}]
        with patch.object(agent['FortiNACAPI'], 'get', side_effect=pages) as get, redirect_stdout(io.StringIO()) as out:
            self.assertEqual(agent['main'](['--address', 'lab', '--token', 'test', '--sections', '']), 0)
        get.assert_called_with('/api/v2/settings/integration/device-mgmt-api?start=1&count=1')
        header, raw = out.getvalue().splitlines()
        self.assertEqual(header, '<<<fortinac_device_mgmt:sep(0)>>>')
        self.assertNotIn('private', raw)
        api = Mock(CheckPlugin=SimpleNamespace, Result=SimpleNamespace, Service=SimpleNamespace,
                   State=SimpleNamespace(OK=0, WARN=1), check_levels=Mock(return_value=[]))
        with patch.dict('sys.modules', {'cmk.agent_based.v2': api}):
            module = runpy.run_path(str(FAMILY / 'agent_based/fortinac_mdm.py'))
        plugin = module['check_plugin_fortinac_device_mgmt']
        section = module['parse_fortinac_device_mgmt']([[raw]])
        items = [service.item for service in plugin.discovery_function(section)]
        self.assertEqual(items, ['FortiLAN FortiEdge Cloud', 'FortiLAN Lab'])
        self.assertEqual(plugin.service_name % items[0], 'FortiNAC FortiLAN FortiEdge Cloud')
        check = plugin.check_function
        disabled, = check(items[1], section)
        self.assertEqual(disabled.state, 1)
        self.assertEqual(disabled.summary, 'Disabled')
        api.check_levels.assert_not_called()
        with patch('time.time', return_value=module['_parse_ts'](timestamp) + 900):
            result, = check(items[0], section)
        self.assertFalse(hasattr(result, 'summary'))
        self.assertEqual(result.notice, 'Enabled')
        self.assertIn('Status: Enabled', result.details)
        self.assertIn('Networks: 2', result.details)
        self.assertEqual(result.state, 0)
        self.assertIn('Breitenbach, Combined', result.details)
        self.assertEqual(api.check_levels.call_args.args, (900,))
        self.assertEqual(api.check_levels.call_args.kwargs['levels_upper'], ('fixed', (7200, 10800)))
        for value in (None, '2026-12-29T22:42:12Z'):
            section[items[0]]['lastSuccessfulPoll'] = value
            self.assertEqual(list(check(items[0], section))[-1].state, 1)

    def test_device_management_perfometer(self):
        """
        Verify that the connector Perf-O-Meter displays the successful poll age.

        Input:
            None.

        Output:
            None. Checks the metric binding and one-hour focus range in seconds.

        """
        meters = Mock(Perfometer=SimpleNamespace)
        with patch.dict('sys.modules', {
            'cmk.graphing.v1': SimpleNamespace(Title=str),
            'cmk.graphing.v1.graphs': SimpleNamespace(Graph=SimpleNamespace),
            'cmk.graphing.v1.metrics': Mock(),
            'cmk.graphing.v1.perfometers': meters,
        }):
            graphs = runpy.run_path(str(FAMILY / 'graphing/fortinac.py'))
        meter = graphs['perfometer_fortinac_device_mgmt_age']
        self.assertEqual(meter.segments, ['fortinac_device_mgmt_age'])
        meters.Closed.assert_called_with(0)
        meters.Open.assert_called_with(3600)

    def test_ems_cloud(self):
        """
        Verify consistent EMS type labels for nested and flat MDM records.

        Input:
            None.

        Output:
            None. Checks naming, successful poll age, filtering and credential exclusion.

        """
        agent = runpy.run_path(str(AGENT))
        api = Mock(CheckPlugin=SimpleNamespace, Service=SimpleNamespace, Result=SimpleNamespace,
                   Metric=Mock(return_value=None), check_levels=Mock(return_value=[]))
        with patch.dict('sys.modules', {'cmk.agent_based.v2': api}):
            module = runpy.run_path(str(FAMILY / 'agent_based/fortinac_mdm.py'))
        plugin = module['check_plugin_fortinac_mdm']
        stamp = '2026-12-30T22:47:59.000+00:00'
        details = dict(registrationInterval=3600, lastPoll=stamp, lastSuccessfulPoll=stamp, requestURL='private')
        name = 'FortiEMSCloud Test'
        nested = dict(id=9, name=name, type='FORTINET_EMS_MDM', details=details)
        flat = dict(dbid=9, name=name, pluginName='FortiEMS', poll=True, lastSuccessfulPoll=stamp)
        for rows in ([nested, dict(name='RADIUS', type='RADIUS', details={})], [flat]):
            pages = [{}, {'status': 'success', 'results': rows}, {}]
            args = ['--address', 'lab', '--token', 'test', '--sections', '']
            with patch.object(agent['FortiNACAPI'], 'get', side_effect=pages) as get, redirect_stdout(io.StringIO()) as out:
                self.assertEqual(agent['main'](args), 0)
            get.assert_any_call('/api/v2/settings/integration/mdm')
            header, raw = out.getvalue().splitlines()
            self.assertEqual(header, '<<<fortinac_mdm:sep(0)>>>')
            self.assertNotIn('private', raw)
            self.assertEqual(json.loads(raw)['results'][0]['id'], 9)
            section = module['parse_fortinac_mdm']([[raw]])
            service, = plugin.discovery_function(section)
            self.assertEqual(plugin.service_name % service.item, 'FortiNAC Fortinet EMS MDM FortiEMSCloud Test')
            with patch('time.time', return_value=module['_parse_ts'](stamp) + 600):
                list(plugin.check_function(service.item, {}, section))
            self.assertEqual(api.check_levels.call_args.args, (600,))

    def test_connector_types(self):
        """
        Verify explicit connector types take precedence over plugin aliases.

        Input:
            None.

        Output:
            None. Checks readable type labels, unchanged names and acronym handling.

        """
        with patch.dict('sys.modules', {'cmk.agent_based.v2': Mock()}):
            module = runpy.run_path(str(FAMILY / 'agent_based/fortinac_mdm.py'))
        for kind, label in (('MICROSOFT_INTUNE_MDM', 'Microsoft Intune MDM'),
                            ('FORTINET_EMS_MDM', 'Fortinet EMS MDM'), ('RADIUS', 'RADIUS'),
                            ('CUSTOM_API_MDM', 'Custom API MDM'), ('FORTILAN', 'FortiLAN')):
            row = {'type': kind, 'name': 'CH-Test_01', 'pluginName': 'Other'}
            self.assertEqual(module['_connector_item'](row, 'MDM'), f'{label} CH-Test_01')

    def test_mdm_services(self):
        """
        Verify typed MDM item names and polling results for multiple connections.

        Input:
            None.

        Output:
            None. Checks names, duplicate handling, individual ages and warning isolation.

        """
        api = Mock(AgentSection=SimpleNamespace, CheckPlugin=SimpleNamespace,
                   Service=SimpleNamespace, Result=SimpleNamespace, Metric=Mock(return_value=None),
                   check_levels=Mock(return_value=[]), State=SimpleNamespace(OK=0, WARN=1))
        with patch.dict('sys.modules', {'cmk.agent_based.v2': api}):
            module = runpy.run_path(str(FAMILY / 'agent_based/fortinac_mdm.py'))
        rows = [
            {'name': 'MDM Intune', 'pluginName': 'MSInTuneServer', 'poll': True, 'lastSuccessfulPoll': 250},
            {'name': 'MDM Jamf', 'poll': True},
            {'name': 'Lab', 'id': 5, 'poll': False},
            {'name': 'Lab', 'id': 6, 'poll': True, 'lastSuccessfulPoll': 100},
            {'pluginName': 'Fallback'},
        ]
        clean = runpy.run_path(str(AGENT))['_sanitize_mdm']({'results': rows})
        section = module['parse_fortinac_mdm']([[json.dumps(clean)]])
        plugin = module['check_plugin_fortinac_mdm']
        items = [service.item for service in plugin.discovery_function(section)]
        self.assertEqual(items, ['Microsoft Intune MDM MDM Intune', 'MDM MDM Jamf', 'MDM Lab [5]', 'MDM Lab [6]', 'Fallback'])
        self.assertEqual(plugin.service_name % items[0], 'FortiNAC Microsoft Intune MDM MDM Intune')
        with patch('time.time', return_value=300):
            outputs = [list(plugin.check_function(item, {}, section)) for item in items]
        self.assertEqual([call.args[0] for call in api.check_levels.call_args_list], [50, 200])
        self.assertEqual(outputs[1][-1].state, 1)
        self.assertEqual(outputs[2][-1].summary, 'Polling disabled')
        self.assertEqual(list(plugin.check_function('removed', {}, section)), [])

    def test_remote_group_pages(self):
        """
        Verify shared collection pagination across mixed remote group types.

        Input:
            None.

        Output:
            None. Checks complete collection and rejection of partial or repeated pages.

        """
        collect = runpy.run_path(str(AGENT))['_paged_results']
        client = Mock()
        rows = [{'id': i, 'type': i % 2} for i in range(44)]
        first = {'results': rows[:25], 'filtered': 44, 'total': 50}
        client.get.side_effect = [first, {'results': rows[25:]}]
        self.assertEqual(collect(client, '/groups')['results'], rows)
        client.get.assert_called_with('/groups?start=25&count=19')
        for tail in (first, {'results': []}, {'status': 'error'}):
            client.get.side_effect = [first, tail]
            self.assertEqual(collect(client, '/groups'), {})

    def test_entra_summary(self):
        """
        Check linked status counts, informational orphans and the oldest linked sync.

        Input:
            None.

        Output:
            None. Verifies details, severity, age calculation and metric settings.

        """
        levels = Mock(return_value=[])
        api = Mock(State=SimpleNamespace(OK=0, WARN=1, CRIT=2, UNKNOWN=3),
                   Result=SimpleNamespace, Metric=Mock(return_value=None),
                   render=SimpleNamespace(date=str, timespan=str), check_levels=levels)
        with patch.dict('sys.modules', {'cmk.agent_based.v2': api}):
            module = runpy.run_path(str(FAMILY / 'agent_based/fortinac_remotegroup.py'))
        rows = [{'type': 1, 'groupSource': {'id': 1}, 'name': f'group-{i}', 'sourceStatus': int(i >= 3),
                 'lastSyncTime': 100000 if i == 4 else 200000} for i in range(25)]
        rows[0]['lastSyncTime'] = 0
        rows.append({'type': 1, 'name': 'old', 'sourceStatus': 1, 'groupSource': None, 'lastSyncTime': 1})
        section = module['parse_fortinac_entra_id']([[json.dumps({'results': rows})]])
        with patch('time.time', return_value=300):
            results = list(module['check_fortinac_entra_id']({}, section))
        summaries = [(r.summary, r.state) for r in results if hasattr(r, 'summary')]
        self.assertEqual(summaries, [('Remote groups: 25', 0), ('Synced: 3', 0), ('Disconnected: 22', 2),
                                     ('Orphaned: 1', 0)])
        details = '\n'.join(r.details for r in results if hasattr(r, 'details'))
        self.assertEqual(details.count('group-'), 25)
        self.assertIn('Orphaned (1)\nold', details)
        self.assertIn('group-4 — last sync: 100.0', details)
        self.assertIn('group-0 — last sync: not reported', details)
        self.assertEqual(levels.call_args.args, (200,))
        self.assertEqual(levels.call_args.kwargs['label'], 'Oldest sync')
        self.assertEqual(levels.call_args.kwargs['metric_name'], 'fortinac_entra_id_sync_age')

    def test_device_totals(self):
        """
        Verify device collection alongside automatic queries, the FortiNAC service name and the combined history graph.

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
        get.assert_any_call('/api/v2/host/device-identity?start=0&count=1')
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
