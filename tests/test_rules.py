from mi_agent import rules


def test_cpu_is_symptom_when_wps_exhausted():
    d = {"opsramp.alerts": {"alerts": [{"id": "ALR-3", "subject": "HostCpuHigh on vm-sap-db-01", "state": "CRITICAL",
                                        "description": "CPU 92%", "resource": "vm-sap-db-01"}]},
         "sap.wp.status": {"dialog": {"busy": 20, "total": 20, "busy_ratio": 1.0}}}
    f = rules.analyze({"number": "INC1"}, d)
    assert f["status"] == "ruled_out" and "symptom" in f["hypothesis"]


def test_host_alert_outside_incident_scope_is_ignored():
    d = {"opsramp.alerts": {"alerts": [{"id": "A", "subject": "HostCpuHigh on vm-sap-db-01", "state": "CRITICAL",
                                        "description": "CPU 92%", "resource": "vm-sap-db-01"}]}}
    f = rules.analyze({"number": "INC2", "impacted_cis": ["mail-gw-01", "exo-tenant-prod"]}, d)
    assert f["status"] == "ruled_out" and "SAP" not in f["hypothesis"]
