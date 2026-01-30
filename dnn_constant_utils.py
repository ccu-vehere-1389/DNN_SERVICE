#Author: Nilesh Sengupta
#Define Constants in use for session_predictor.py
flow_config_file_path = '/usr/local/etc/dictionaries/dnn/config_flow.json'
session_config_file_path = '/usr/local/etc/dictionaries/dnn/config.json'
alert_tmp_dir_path = '/var/log/vehere/dpi/mldnn_tmp'
str_flow_data = 'flow'
str_session_data = 'session'
str_src_ip = "src_ip"
str_dst_ip = "dst_ip"
str_sesion_id = "session_id"
str_dpi_protocol = "dpi_protocol"
str_protocol = "protocol"
str_start_time_str = "start_time_str"
str_ip_protocol = "ip_protocol"
str_src_port = "src_port"
str_dst_port = "dst_port"
str_attack_type_dos = "DoS"
str_attack_type_worms = "Worms"
str_attack_type_fuzzers = "Fuzzers"
str_attack_type_reconnaissance = "Reconnaissance"
str_attack_type_exfiltration = "Exfiltration"
str_attack_type_dns_exfiltration = "DNS Exfiltration"
str_attack_type_impact = "Impact"
str_whitelist_all_possible_value = 'any'
str_score = "score"
str_FQDN_count = "FQDN_count"
str_subdomain_length = 'subdomain_length'
str_upper = "upper"
str_lower = "lower"
str_numeric = "numeric"
str_entropy = "entropy"
str_labels = "labels"
str_labels_max = "labels_max"
str_labels_average = "labels_average"
str_server_entropy = "server_entropy"
str_dns_name = "dns_name"
str_match_body = "match_body"
str_pkts = "pkts"
str_spkts = "spkts"
str_dpkts = "dpkts"
str_bytes = "bytes"
str_sbytes = "sbytes"
str_dbytes  = "dbytes"
str_rate = "rate"
str_srate = "srate"
str_drate = "drate"
str_dur = "dur"
str_session = "session"
str_network = "network"
str_transport = "transport"
str_alert_category = "alert_category"
str_rule_name = "ML DNN Alert"
str_alert_type = "ML Behaviour Anomaly"
str_id = "id"
str_rulename = "rule_name"
str_alerttype = "alert_type"
str_severity = "severity"
str_risk_score = "risk_score"
str_priority = "priority"
str_asset_factor = "asset_factor"
str_range = "Range"
str_high = "High"
str_critical = "Critical"
str_low = "Low"
str_medium = "Medium"
str_hour  = "hour"
str_session_protocol = "session_protocol"
str_index_name = "index_name"
str_netflow_index_name = "logvehere-probe-flow-n"
str_sflow_index_name = "logvehere-probe-flow-s"
str_alert_description = "alert_description"
maintain_alert_priority_dst_dir="/var/log/vehere/dpi/mldnn_alerts"
lateral_movement_protocols = ["epmap.dce_rpc","kerberos.kerberos","microsoft-ds.smbv23","ms-wbt-server.rdp","netbios-ns.netbios",
                              "netbios.smbv23","netbios-ssn.netbios","ssdp.ssdp","unknown.dce_rpc", "netbios-ssn.unkown"]
str_ML_DNS="ML DNS"
str_attack_type_lateral_movement="Lateral Movement"
str_attack_type_generic="Generic"
str_attack_type_fuzzer="Fuzzers"
str_attack_type_initial_access="Initial Access"
str_attack_type_analysis="Analysis"
str_attack_type_discovery="Discovery"
str_attack_type_worm="Worms"
str_attack_type_exploit="Exploits"
str_attack_type_shellcode="Shellcode"
str_attack_type_execution="Execution"
str_attack_type_man_in_the_middle="Man In The Middle"
str_attack_type_privilege_escalation="Privilege Escalation"
str_attack_type_command_and_control="Command and Control"
str_attack_type_collection="Collection"
str_attack_type_credential_access="Credential Access"
str_attack_type_defense_evasion="Defense Evasion"
str_attack_type_persistence="Persistence"
str_attack_type_resource_development="Resource Development"
str_client_entropy="client_entropy"
str_data_hoarding_description = "Pre-exfiltration behaviors have been observed on a host that has received abnormally high amounts of data from one or more hosts within a short period of time."
str_src_host = "src_host"
str_dst_host = "dst_host"
str_domain_name = "domain_name"
attack_analysis_mapping = {
    "Reconnaissance": "reconnaissance",
    "Resource Development": "resource_development",
    "Initial Access": "initial_access",
    "Execution": "execution",
    "Persistence": "persistence",
    "Privilege Escalation": "privilege_escalation",
    "Defense Evasion": "defense_evasion",
    "Credential Access": "credential_access",
    "Discovery": "discovery",
    "Lateral Movement": "lateral_movement",
    "Collection": "collection",
    "Command & Control": "command_and_control",
    "Exfiltration": "exfiltration",
    "Impact": "impact"
}