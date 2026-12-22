import warnings

import pytest

from sigma.collection import SigmaCollection

from sigma.backends.QRadarAQL import QRadarAQLBackend
from sigma.pipelines.QRadarAQL.QRadarAQL import QRadarAQL_payload_pipeline, \
    QRadarAQL_fields_pipeline

pipelines = [QRadarAQL_payload_pipeline, QRadarAQL_fields_pipeline]


def test_qradar_field_mapping_unstructured_field():
    for pipeline in pipelines:
        assert QRadarAQLBackend(pipeline()).convert(
            SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    product: windows
                    service: sysmon 
                detection:
                    sel:
                        CommandLine: val1
                        ImagePath: val2
                        uri: val3
                    condition: sel
            """)
        ) == [
                   'SELECT * FROM events WHERE devicetype=12 AND Command=\'val1\' AND '
                   '"Process Path"=\'val2\' AND LOWER(URL) LIKE \'%val3%\''
               ]


def test_qradar_field_mapping_unstructured_part_field():
    for pipeline in pipelines:
        assert QRadarAQLBackend(pipeline()).convert(
            SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    product: windows
                    service: sysmon 
                detection:
                    sel:
                        a1: val1
                        a2: val2
                    condition: sel
            """)
        ) == [
                   "SELECT * FROM events WHERE devicetype=12 AND LOWER(Command) LIKE "
                   "'%a1%val1%' AND LOWER(Command) LIKE '%a2%val2%'"
               ]


def test_qradar_field_mapping_unstructured_part_field_contains():
    for pipeline in pipelines:
        assert QRadarAQLBackend(pipeline()).convert(
            SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    product: windows
                    service: sysmon 
                detection:
                    sel:
                        a1|contains: val1
                        a2|startswith: val2
                        a3|endswith: val3
                    condition: sel
            """)
        ) == [
                   "SELECT * FROM events WHERE devicetype=12 AND LOWER(Command) LIKE "
                   "'%a1%val1%' AND LOWER(Command) LIKE '%a2%val2%' AND LOWER("
                   "Command) LIKE '%a3%val3%'"
               ]


def test_qradar_field_mapping_unstructured_field_number_value():
    for pipeline in pipelines:
        assert QRadarAQLBackend(pipeline()).convert(
            SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    product: test
                detection:
                    sel:
                        properties.message: 3
                    condition: sel
            """)
        ) == [
                   "SELECT * FROM events WHERE Message LIKE '%3%'"
               ]


def test_qradar_list_field_mapping():
    for pipeline in pipelines:
        assert QRadarAQLBackend(pipeline()).convert(
            SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    product: windows
                    service: sysmon 
                detection:
                    sel:
                        CommandLine: val1
                        Image: val2
                    condition: sel
            """)
        ) == [
                   "SELECT * FROM events WHERE devicetype=12 AND Command='val1' AND "
                   "(\"Process Path\"='val2' OR \"Process Name\"='val2')"
               ]


def test_qradar_concat():
    for pipeline in pipelines:
        assert QRadarAQLBackend(pipeline()).convert(
            SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    category: test_category
                detection:
                    sel:
                        ImageLoaded: 'C:\Program Files\Dell\SARemediation\plugin\log.dll'
                    condition: sel
            """)
        ) == [
                    "SELECT * FROM events WHERE CONCAT('file directory', '/', "
                    "filename)='C:\Program Files\Dell\SARemediation\plugin\log.dll'"
               ]


def test_qradar_only_log_source_detection():
    for pipeline in pipelines:
        with pytest.raises(TypeError):
            assert QRadarAQLBackend(pipeline()).convert(
                SigmaCollection.from_yaml(f"""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                    detection:
                        sel:
                            eventSource: 'WindowsAuthServer'
                        condition: sel
                """)
            )


def test_qradar_log_source_value_mapping_with_logsource_devicetype():
    for pipeline in pipelines:
        assert QRadarAQLBackend(pipeline()).convert(
            SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    service: apache
                detection:
                    sel:
                        eventSource: 'WindowsAuthServer'
                        eventName: 'Potential ransomware activity'
                    condition: sel
            """)
        ) == [
                   "SELECT * FROM events WHERE devicetype IN(10, 12) AND QIDNAME("
                   "qid)='Potential ransomware activity'"
               ]


def test_qradar_log_source_not_supported_value_mapping():
    for pipeline in pipelines:
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            assert QRadarAQLBackend(pipeline()).convert(
                SigmaCollection.from_yaml(f"""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                    detection:
                        sel:
                            eventSource: 'unmapped eventSource value'
                            eventName: 'Potential ransomware activity'
                        condition: sel
                """)
            ) == [
                "SELECT * FROM events WHERE QIDNAME(qid)='Potential ransomware "
                "activity'"
            ]
            assert len(w) == 1
            warn = w[0]
            assert issubclass(warn.category, UserWarning)
            assert "not a supported log source type" in str(warn.message)


def test_QRadar_wildcard_unstructured_fields():
    for pipeline in pipelines:
        assert QRadarAQLBackend(pipeline()).convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                detection:
                    selection:
                        properties.message: Add user
                    condition: selection
            """)
        ) == [
                   "SELECT * FROM events WHERE LOWER(Message) LIKE '%add user%'"

               ]


def test_QRadar_wildcard_unstructured_fields_or_condition():
    for pipeline in pipelines:
        assert QRadarAQLBackend(pipeline()).convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                detection:
                    selection:
                        properties.message:
                        - Add user
                        - Delete user
                    condition: selection
            """)
        ) == [
                   "SELECT * FROM events WHERE LOWER(Message) LIKE '%add user%' "
                   "OR LOWER(Message) LIKE '%delete user%'"

               ]


@pytest.mark.parametrize("pipeline", pipelines)
@pytest.mark.parametrize("selection, expected", [
    ("DestinationPort: 443", "destinationport=443"),
    ("DestinationIp|cidr: 192.0.2.0/24", "INCIDR('192.0.2.0/24', destinationip)"),
])
def test_qradar_typed_host_fields(pipeline, selection, expected):
    rules = SigmaCollection.from_yaml(f"""
        title: Test
        status: test
        logsource:
            category: network_connection
            product: windows
        detection:
            sel:
                {selection}
            condition: sel
    """)
    assert QRadarAQLBackend(pipeline()).convert(rules) == [
        f"SELECT * FROM events WHERE devicetype=12 AND {expected}"
    ]


def test_QRadar_host_fields_ipv6_to_cidr():
    for pipeline in pipelines:
        assert QRadarAQLBackend(pipeline()).convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                detection:
                    selection:
                        ProcessPath|endswith: '/file'
                        DestinationIp|startswith: 
                        - '::1'
                        - 'fd'
                    condition: selection
            """)
        ) == [
                   "SELECT * FROM events WHERE LOWER(\"Process Path\") LIKE '%/file' "
                   "AND (INCIDR('::1/128', destinationip) OR INCIDR('fd::/16', "
                   "destinationip))"
               ]


def test_QRadar_host_fields_ipv4_to_cidr():
    for pipeline in pipelines:
        assert QRadarAQLBackend(pipeline()).convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                detection:
                    selection:
                        DestinationIp|startswith: 
                        - '127.'
                        - '172.21.'
                    condition: selection
            """)
        ) == [
                   "SELECT * FROM events WHERE INCIDR('127.0.0.0/8', "
                   "destinationip) OR INCIDR('172.21.0.0/16', destinationip)"
               ]


def test_QRadar_host_fields_no_ip_to_cidr():
    for pipeline in pipelines:
        with pytest.raises(ValueError):
            assert QRadarAQLBackend(pipeline()).convert(
                SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                    detection:
                        selection:
                            DestinationIp|startswith: 
                            - 'not ip'
                        condition: selection
                """)
            )
