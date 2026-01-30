# Author: Nilesh Sengupta

import os
import csv
import pandas as pd
import numpy as np
import json
from datetime import datetime, timedelta
import logging
import sys
import traceback
import multiprocessing
import ipaddress
import time
import gc
import concurrent.futures
from sklearn.ensemble import IsolationForest
import joblib
from math import log2
from dnn_configloader import config_loader
from dnn_constant_utils import *
import requests
from requests.auth import HTTPBasicAuth


class dnnutil:

    def __init__(self, data_type):
        # Initialize configuration based on the data type
        if(data_type == str_flow_data):
            self.config_loader_object = config_loader(str_flow_data)
            self.config_loader_object.initialize_property()
        if(data_type == str_session_data):
            self.config_loader_object = config_loader(str_session_data)
            self.config_loader_object.initialize_property()

    def get_file_modification_time(self, file_path):
        # Get the last modification time of a file
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        return os.path.getmtime(file_path)
    
    def remove_files_in_directory(self, directory, filenames):
        # Remove specified files in a directory and log the operation
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        for filename in filenames:
            file_path = filename
            try:
                if os.path.isfile(file_path):
                    with open(file_path, 'r') as f:
                        pass
                    os.remove(file_path)
                    logging.info(f"Deleted: {file_path} !")
            except Exception as e:
                logging.info(f"Error deleting {file_path}: {e}")

    def log_and_return_error(self, message):
        # Log an error message and return a status code
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        logging.error(message)
        return 1

    def calculate_entropy(self, s):
        # Calculate the entropy of a string
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        if not s:
            return 0

        entropy = 0
        total_chars = len(s)

        for char in set(s):
            try:
                prob = s.count(char) / total_chars
                entropy -= prob * log2(prob)
            except:
                logging.error(f'Could not process string {s}')

        return entropy
    
    def derive_session_exfiltration_data(self, data):
        # Extract session exfiltration data features required by iForest from the given data
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        data_session_exfil = pd.DataFrame()
        data_session_exfil[str_pkts] = data[str_spkts] + data[str_dpkts]
        data_session_exfil[str_bytes] = data[str_sbytes] + data[str_dbytes]
        data_session_exfil[str_spkts] = data[str_spkts]
        data_session_exfil[str_dpkts] = data[str_dpkts]
        data_session_exfil[str_sbytes] = data[str_sbytes]
        data_session_exfil[str_dbytes] = data[str_dbytes]
        data_session_exfil[str_rate] = np.where(data[str_dur] != 0, (data[str_spkts] + data[str_dpkts]) / data[str_dur], 0)
        data_session_exfil[str_srate] = np.where(data[str_dur] != 0, data[str_spkts] / data[str_dur], 0)
        data_session_exfil[str_drate] = np.where(data[str_dur] != 0, data[str_dpkts] / data[str_dur], 0)
        data_session_exfil.loc[(data[str_dur] == 0), [str_rate, str_srate, str_drate]] = 0
        return data_session_exfil
    
    def get_asset_factor_by_src_ip(self, src_ip):
        # Get the asset factor by source IP address
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        try:
            with open(self.config_loader_object.asset_factor_file_path, 'r') as file:
                asset_factor_map = json.load(file)
            if(src_ip == '0' or ':' in src_ip):
                return 1
            else:
                return(self.get_asset_factor_value(asset_factor_map, src_ip))
        except:
            return 1
        
    def get_asset_factor_value(self, asset_factor_map, client_host):
        # Retrieve the asset factor value for a client host from the asset factor map
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        asset_factor_default = 1
        client_ip = ipaddress.IPv4Address(client_host)
        for k, v in asset_factor_map.items():
            for x, y in v.items():
                set_arr = y[str_range]
                for item in set_arr:
                    if '/' in item:  # Check if item is an IP range
                        network = ipaddress.IPv4Network(item, strict=False)
                    else:
                        network = ipaddress.IPv4Network(item + '/32', strict=False)  # Treat single IPs as /32
                    if client_ip in network:
                        asset_factor_default = int(y[str_asset_factor])
                        return asset_factor_default
        return asset_factor_default

    def calculate_severity(self, severity):
        # Calculate severity level based on the severity value
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        if(severity == 9 or severity == 10):
            return str_critical
        elif(severity == 8 or severity == 7):
            return str_high
        elif(severity == 4 or severity == 5 or severity == 6):
            return str_medium
        else:
            return str_low
    
    def get_risk_score_map(self, risk_score):
        #Get risk score map, i.e Low, Medium, High and Critical from risk score values
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        if 81 <= risk_score <= 100:
            return str_critical
        elif 61 <= risk_score <= 80:
            return str_high
        elif 31 <= risk_score <= 60:
            return str_medium
        elif 1 <= risk_score <= 30:
            return str_low
    #Whitelist severity corresponds to priority value
    def get_whitelist_severity_map(self, whitelist_severity):
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        if whitelist_severity == 0:
            return str_critical
        elif whitelist_severity == 1:
            return str_high
        elif whitelist_severity == 2:
            return str_medium
        elif whitelist_severity == 3:
            return str_low
    def extract_json_objects_from_dir(self, directory_path):
        # Extract JSON objects from a specified directory
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        json_objects = []
        current_time = datetime.now()

        for filename in os.listdir(directory_path):
            if filename.endswith(".json"):
                file_path = os.path.join(directory_path, filename)
                modified_time = datetime.fromtimestamp(os.path.getmtime(file_path))
                time_difference = current_time - modified_time
                if time_difference <= timedelta(hours=self.config_loader_object.alert_suppress_time):
                    with open(file_path, 'r') as file:
                        for line in file:
                            try:
                                json_objects.append(json.loads(line))
                            except Exception as e:
                                logging.info(f'Error reading from {filename}: {e}')
                                file_to_delete = os.path.join(directory_path, filename)
                                os.remove(file_to_delete)
                                continue
                else:
                    logging.info(f'Skipping {filename}: Not modified in the last {self.config_loader_object.alert_suppress_time} hours')

        return json_objects

    def get_details(self, record):
        # Get detailed information from a record
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        src_ip = record[str_match_body][str_network][str_src_ip]
        dst_ip = record[str_match_body][str_network][str_dst_ip]
        alert_category = record[str_alert_category]
        score = record[str_score]
        srcIP = src_ip.split(".")
        dstIP = dst_ip.split(".")
        is_src_private = src_ip.startswith("192.168.") or src_ip.startswith("10.") or (srcIP[0] == "172" and int(srcIP[1]) >= 16 and int(srcIP[1]) <= 31)
        is_dst_private = dst_ip.startswith("192.168.") or dst_ip.startswith("10.") or (dstIP[0] == "172" and int(dstIP[1]) >= 16 and int(dstIP[1]) <= 31)
        dpi_protocol = record[str_match_body][str_session][str_dpi_protocol]
        
        return src_ip, dst_ip, alert_category, score, srcIP, dstIP, is_src_private, is_dst_private, dpi_protocol
    

    def fetch_session_data(self,session_id, db_ip, db_user, db_password):
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        url = f'https://{db_ip}:9200/logvehere-probe-*/_search'
        auth = HTTPBasicAuth(db_user, db_password)

        headers = {
            'Content-Type': 'application/json',
        }

        query = {
            "query": {
                "match": {
                    "session.id": session_id
                }
            }
        }

        response = requests.post(url, headers=headers, auth=auth, data=json.dumps(query), verify=False)

        if response.status_code == 200:
            data = response.json()
            return data
        else:
            logging.error(f"Error: {response.status_code}, {response.text}")
            return {}
        

    def get_whitelist_details(self, record, db_ip, db_user, db_password):
        # Get details for whitelist matching from a record
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        src_ip = record[str_match_body][str_network][str_src_ip]
        dst_ip = record[str_match_body][str_network][str_dst_ip]
        src_port = record[str_match_body][str_transport][str_src_port]
        dst_port = record[str_match_body][str_transport][str_dst_port]
        sessionprotocol = record[str_match_body][str_session][str_protocol]
        dpiprotocol = record[str_match_body][str_session][str_dpi_protocol]
        start_time_str = record[str_match_body][str_session][str_start_time_str]
        dt_object = datetime.strptime(start_time_str, "%Y-%m-%d %H:%M:%S.%f")
        hour = dt_object.hour
        category = record[str_alert_category]
        attack_category_mapping = {
                                    str_attack_type_fuzzer: str_attack_type_initial_access,
                                    str_attack_type_analysis: str_attack_type_discovery,
                                    str_attack_type_worm: str_attack_type_lateral_movement,
                                    str_attack_type_exploit: str_attack_type_execution,
                                    str_attack_type_shellcode: str_attack_type_execution,
                                    str_attack_type_man_in_the_middle: str_attack_type_privilege_escalation,
                                    str_attack_type_dos: str_attack_type_impact,
                                    str_attack_type_dns_exfiltration: str_attack_type_exfiltration
                                  }
        if category in attack_category_mapping:
            category = attack_category_mapping[category]

        if(category == str_attack_type_command_and_control):
            category = "Command & Control"
        severity = str(record[str_priority])
        session_id = record[str_match_body][str_session][str_id]
        session_data = self.fetch_session_data(session_id, db_ip, db_user, db_password)['hits']['hits'][0]['_source']
        try:
            ssl_server_name = session_data["payload"]["ssl_server_name"]
        except KeyError:
            ssl_server_name = ""
        try:
            host_name = session_data["network"]["dst_host"]
        except KeyError:
            host_name = ""
        
        return hour, src_ip, src_port, dst_ip, dst_port, sessionprotocol, dpiprotocol, category, severity, ssl_server_name, host_name

    def create_exfiltration_alert_dictionary(self, attack_category, score_value, Asset_Factor, session_id, dpi_protocol, protocol, start_time_str, src_ip, dst_ip, ip_protocol, src_port, dst_port, alertCat, client_entropy, server_entropy, src_host, dst_host):
        # Create a dictionary for exfiltration alert details
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        risk_score = self.config_loader_object.alert_impact_factor[attack_category] * (self.config_loader_object.severity[attack_category] + self.config_loader_object.cia_factor[attack_category] + Asset_Factor)
        severity = self.calculate_severity(self.config_loader_object.severity[attack_category])
        if(str(src_host) == "0"):
            src_host = ""
        if(str(dst_host) == "0"):
            dst_host = ""
        json_dict = {
            str_match_body: {
                str_session: {
                    str_id: session_id,
                    str_dpi_protocol: dpi_protocol,
                    str_protocol: protocol,
                    str_start_time_str: start_time_str,
                    str_server_entropy: str(server_entropy),
                    str_client_entropy: str(client_entropy)
                },
                str_network: {
                    str_src_ip: src_ip,
                    str_dst_ip: dst_ip,
                    str_ip_protocol: ip_protocol,
                    str_src_host: src_host,
                    str_dst_host: dst_host
                },
                str_transport: {
                    str_src_port: src_port,
                    str_dst_port: dst_port
                }
            },
            str_score: score_value,
            str_rulename: str_rule_name,
            str_alerttype: str_alert_type,
            str_severity: self.config_loader_object.severity[attack_category],
            str_alert_category: alertCat,
            str_risk_score: self.config_loader_object.alert_impact_factor[attack_category] * (self.config_loader_object.severity[attack_category] + self.config_loader_object.cia_factor[attack_category] + Asset_Factor),
            str_priority: self.config_loader_object.priority[attack_category],
            str_alert_description: self.config_loader_object.alert_description[str_attack_type_exfiltration]
        }
        return risk_score, severity, json_dict

    def get_risk_severity_alert_dictionary(self, class_detected, index_value, session_id, dpi_protocol, protocol, start_time_str, src_ip, Asset_Factor, dst_ip, ip_protocol, src_port, dst_port, final_pred, server_entropy, client_entropy, src_host, dst_host):
        # Get a dictionary containing risk and severity alert details
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        risk_score = self.config_loader_object.alert_impact_factor[class_detected[int(index_value)]] * (self.config_loader_object.severity[class_detected[int(index_value)]] + self.config_loader_object.cia_factor[class_detected[int(index_value)]] + Asset_Factor)
        severity = self.calculate_severity(self.config_loader_object.severity[class_detected[int(index_value)]])
        if(str(src_host) == "0"):
            src_host = ""
        if(str(dst_host) == "0"):
            dst_host = ""
        json_dict = {
            str_match_body: {
                str_session: {
                    str_id: session_id,
                    str_dpi_protocol: dpi_protocol,
                    str_protocol: protocol,
                    str_start_time_str: start_time_str,
                    str_server_entropy: str(server_entropy),
                    str_client_entropy: str(client_entropy)
                },
                str_network: {
                    str_src_ip: src_ip,
                    str_dst_ip: dst_ip,
                    str_ip_protocol: ip_protocol,
                    str_src_host: src_host,
                    str_dst_host: dst_host
                },
                str_transport: {
                    str_src_port: src_port,
                    str_dst_port: dst_port
                }
            },
            str_score: final_pred[int(index_value)][1] * 100,
            str_rulename: str_rule_name,
            str_alerttype: str_alert_type,
            str_severity: self.config_loader_object.severity[class_detected[int(index_value)]],
            str_alert_category: class_detected[int(index_value)],
            str_risk_score: risk_score,
            str_priority: self.config_loader_object.priority[class_detected[int(index_value)]],
            str_alert_description: self.config_loader_object.alert_description[class_detected[int(index_value)]]
        }

        return risk_score, severity, json_dict
    
    def get_risk_severity_alert_dictionary_by_type(self, class_detected, score, session_id, dpi_protocol, protocol, start_time_str, src_ip, Asset_Factor, dst_ip, ip_protocol, src_port, dst_port, server_entropy, client_entropy, rule, domain_name, src_host, dst_host):
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        risk_score = self.config_loader_object.alert_impact_factor[class_detected] * (self.config_loader_object.severity[class_detected] + self.config_loader_object.cia_factor[class_detected] + Asset_Factor)
        severity = self.calculate_severity(self.config_loader_object.severity[class_detected])
        if(str(src_host) == "0"):
            src_host = ""
        if(str(dst_host) == "0"):
            dst_host = ""
        json_dict = {
            str_match_body: {
                str_session: {
                    str_id: session_id,
                    str_dpi_protocol: dpi_protocol,
                    str_protocol: protocol,
                    str_start_time_str: start_time_str,
                    str_server_entropy: str(server_entropy),
                    str_client_entropy: str(client_entropy)
                },
                str_network: {
                    str_src_ip: src_ip,
                    str_dst_ip: dst_ip,
                    str_ip_protocol: ip_protocol,
                    str_src_host: src_host,
                    str_dst_host: dst_host
                },
                str_transport: {
                    str_src_port: src_port,
                    str_dst_port: dst_port
                }
            },
            str_domain_name: domain_name,
            str_score: score,
            str_rulename: rule,
            str_alerttype: str_alert_type,
            str_severity: self.config_loader_object.severity[class_detected],
            str_alert_category: class_detected,
            str_risk_score: risk_score,
            str_priority: self.config_loader_object.priority[class_detected],
            str_alert_description: f"Possible DGA Domain. The domain {domain_name} looks suspicious and could be possible Command and Control attempt through DGA."
        }

        return risk_score, severity, json_dict
    

    def create_http_tunnel_alert_dictionary(self, session_id, dpi_protocol, protocol, start_time_str, src_ip, dst_ip, ip_protocol, src_port, dst_port, client_entropy, server_entropy, src_host, dst_host,score):
        
        logging.basicConfig(filename=self.config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        risk_score = score*100
        severity = 8
        if(str(src_host) == "0"):
            src_host = ""
        if(str(dst_host) == "0"):
            dst_host = ""
        json_dict = {
            str_match_body: {
                str_session: {
                    str_id: session_id,
                    str_dpi_protocol: dpi_protocol,
                    str_protocol: protocol,
                    str_start_time_str: start_time_str,
                    str_server_entropy: str(server_entropy),
                    str_client_entropy: str(client_entropy)
                },
                str_network: {
                    str_src_ip: src_ip,
                    str_dst_ip: dst_ip,
                    str_ip_protocol: ip_protocol,
                    str_src_host: src_host,
                    str_dst_host: dst_host
                },
                str_transport: {
                    str_src_port: src_port,
                    str_dst_port: dst_port
                }
            },
           
            str_rulename: "ML HTTP_TUNNEL Alert",
            str_alerttype: "Http-tunnel",
            str_severity: 8,
            str_alert_category: "Suspicious tunnelling Anomaly",
            str_risk_score: risk_score,
            str_priority: 1,
            str_alert_description: "HTTP tunnel Anomaly"
        }
        return risk_score, severity, json_dict