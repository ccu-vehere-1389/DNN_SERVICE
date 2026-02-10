#Author: Nilesh Sengupta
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
from dnn_utils import dnnutil
import sklearn
import fastparquet
import onnxruntime as rt
import fnmatch
import argparse
from pyspark.sql import SparkSession
import getopt
import math
import collections
from tld import get_tld
import re
from publicsuffixlist import PublicSuffixList
from pyspark.ml.classification import RandomForestClassifier
from pyspark.ml import Pipeline
from pyspark.ml.classification import RandomForestClassifier
from pyspark.ml.linalg import Vectors
from pyspark.ml.feature import VectorAssembler
from pyspark.ml.evaluation import MulticlassClassificationEvaluator
from pyspark.ml.feature import StringIndexer
from pyspark.ml.feature import IndexToString
from pyspark.ml.classification import GBTClassifier
from pyspark.ml.classification import NaiveBayes
from pyspark.ml.tuning import CrossValidator, ParamGridBuilder
from pyspark.ml.tuning import CrossValidatorModel
from pyspark.ml import PipelineModel
from pyspark.sql.functions import col, round
from pyspark.sql.types import IntegerType, FloatType
from pyspark.ml.feature import StringIndexer
from pyspark.ml.feature import IndexToString
from pyspark.sql import functions as F
from sklearn.feature_extraction.text import CountVectorizer
from tunnel_session_predictor import process_tunnel_data
from darknet_scan_predictor import process_darknet_scan_data



#Creating config loader object for session data
config_loader_object = config_loader(str_session_data)
config_loader_object.initialize_property()
#Setup logging
logging.basicConfig(filename=config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

parser = argparse.ArgumentParser(description="Database connection parameters")

parser.add_argument("db_ip", type=str, help="IP address of the database")
parser.add_argument("db_user", type=str, help="Username for the database")
parser.add_argument("db_password", type=str, help="Password for the database")

args = parser.parse_args()

db_ip = args.db_ip
db_user = args.db_user
db_password = args.db_password

dnnutil_object = dnnutil(str_session_data)

top_1m_domain_list = pd.read_csv(config_loader_object.top_1m_domains)["domain"].tolist()
logging.debug(f'{top_1m_domain_list}')
#Create upsupressed json for Exfiltration
def make_predictions_exfil(data_exfil, alertCat, data_value_count):
    flag = 0
    now = datetime.now()
    timestamp = now.strftime("%Y%m%d%H%M%S%f")
    report_filename = f"file-{timestamp}.json"
    report_path = os.path.join(config_loader_object.dnn_raw_alerts_path, report_filename)

    for index, data in data_exfil.iterrows():
        flag = 1
        src_ip = data[str_src_ip]
        dst_ip = data[str_dst_ip]
        session_id = data[str_sesion_id]
        dpi_protocol = data[str_dpi_protocol]
        protocol = data[str_protocol]
        start_time_str = data[str_start_time_str]
        ip_protocol = data[str_ip_protocol]
        src_port = int(data[str_src_port])
        dst_port = int(data[str_dst_port])
        client_entropy = data[str_client_entropy]
        server_entropy = data[str_server_entropy]
        src_host = data[str_src_host]
        dst_host = data[str_dst_host]

        Asset_Factor = dnnutil_object.get_asset_factor_by_src_ip(src_ip)
        risk_score, severity, json_dict = dnnutil_object.create_exfiltration_alert_dictionary(str_attack_type_exfiltration,20,Asset_Factor,session_id
                                                                                   ,dpi_protocol,protocol,start_time_str,src_ip,dst_ip,ip_protocol,
                                                                                   src_port,dst_port,alertCat, client_entropy, server_entropy, src_host, dst_host)
        if(os.path.exists(report_path)):
            if(risk_score >= config_loader_object.risk_score_threshold[str_attack_type_exfiltration] and severity in config_loader_object.severity_threshold):
                with open(report_path, 'a') as outfile:
                    json_object = json.dumps(json_dict,indent = None)
                    outfile.write(json_object+'\n')
        else:
            if(risk_score >= config_loader_object.risk_score_threshold[str_attack_type_exfiltration] and severity in config_loader_object.severity_threshold):
                with open(report_path, 'w') as outfile:
                    json_object = json.dumps(json_dict,indent = None)
                    outfile.write(json_object+'\n')
    if(flag == 1):
        apply_suppression(report_path,data_value_count)

#Predict Attack labels of parquet files using DNN, model_file is the file path of model_file and parquet_files is the file for which prediction is done
def make_parquet_predictions(model_file, parquet_files):
    now = datetime.now()
    exfiltration_threshold_file_path_timestamp = now.strftime("%Y%m%d")
    sess_opt = rt.SessionOptions()
    sess_opt.intra_op_num_threads = len(config_loader_object.probe_predictor_cores) * 2
    sess = rt.InferenceSession(model_file, sess_opt, providers=['ZendnnExecutionProvider','CPUExecutionProvider'])
    input_name = sess.get_inputs()[0].name
    prediction_index = config_loader_object.attack_types
    prediction_index.sort()
    data_exfil_toPredict = pd.DataFrame()
    for parquet_file in parquet_files:
        data_for_counting_freq = pd.read_parquet(parquet_file, engine='fastparquet')
        data_for_counting_freq = data_for_counting_freq[data_for_counting_freq[str_protocol] != "dns"]

        tunnel_df=pd.read_parquet(parquet_file, engine='fastparquet')

        #endpoint for tunnel_session_predictor (HTTP | HTTPS | DNS)
        #process_tunnel_data(tunnel_df,config_loader_object,dnnutil_object)

        #endpoint for Internal_Darknet_Scan
        process_darknet_scan_data(tunnel_df,config_loader_object,dnnutil_object)


        data = pd.read_parquet(parquet_file, engine='fastparquet').drop_duplicates(subset=[str_dpi_protocol, str_src_ip, str_dst_ip],keep='first')
        dns_data = data[data[str_protocol] == "dns"]
        if(config_loader_object.is_dga_enabled == 1):
            process_dns_data(dns_data)


        data = data[data[str_protocol] != "dns"]

        data_value_count = {}
        data_dos_counter = {}
        for index, row in data_for_counting_freq.iterrows():
            key = f'{row[str_dpi_protocol].lower().strip()}_{row[str_src_ip].lower().strip()}_{row[str_dst_ip].lower().strip()}'
            key = key.lower().strip()
            if key in data_value_count:
                data_value_count[key] += 1
            else:
                data_value_count[key] = 1
            key_dos = f'{row[str_dpi_protocol].lower().strip()}_{row[str_src_ip].lower().strip()}_{row[str_dst_ip].lower().strip()}_{row[str_dst_port]}'
            key_dos = key_dos.lower().strip()

            if key_dos in data_dos_counter:
                data_dos_counter[key_dos] += 1
            else:
                data_dos_counter[key_dos] = 1
        if(data.shape[0] == 0):
            logging.info('DataFrame is empty skipping predictions!')
            continue
        dos_counter = data_dos_counter[max(data_dos_counter, key=data_dos_counter.get)]
        logging.info(f'The highest unique key record count is: {dos_counter}')
        key_to_raise_dos_alert = ''
        if(dos_counter > config_loader_object.dos_threshold):
            key_to_raise_dos_alert=max(data_dos_counter, key=data_dos_counter.get)
        logging.info(f"Loaded data from {parquet_file} NUMBER OF SESSIONS {data.shape}")
        if(config_loader_object.is_isolation_enabled == 1):
            data_session_exfil = dnnutil_object.derive_session_exfiltration_data(data)
            loaded_model_exfil_session = joblib.load(config_loader_object.session_exfiltration_model_path)
            predictions_exfil_session = loaded_model_exfil_session.predict(data_session_exfil)

            if -1 in predictions_exfil_session:
                score_exfil_session = loaded_model_exfil_session.score_samples(data_session_exfil[predictions_exfil_session == -1])
                rows_to_predict_for_sessionExfil = data[predictions_exfil_session == -1]
                rows_to_predict_for_sessionExfil = rows_to_predict_for_sessionExfil[score_exfil_session < config_loader_object.threshold[str_attack_type_exfiltration]]
                make_predictions_exfil(rows_to_predict_for_sessionExfil,str_attack_type_exfiltration, data_value_count)
        data_copy = data.drop(config_loader_object.drop_columns, axis=1)
        norm_params = pd.read_csv(config_loader_object.normalization_params_file_path)
        norm_params = norm_params.astype({'max': 'float32', 'min': 'float32'})

        for col in data_copy.columns:
            data_copy[col] = data_copy[col].astype('float32')
            data_copy[col] = data_copy[col].fillna(0.0)
            data_copy.loc[~np.isfinite(data_copy[col].values), col] = 1.0
            if col in norm_params['feature'].values:
                max_value = norm_params.loc[norm_params['feature'] == col, 'max'].values[0]
                min_value = norm_params.loc[norm_params['feature'] == col, 'min'].values[0]
                data_copy[col] = data_copy[col].fillna(0.0)
                data_copy.loc[~np.isfinite(data_copy[col].values), col] = max_value
                data_copy[col] = (data_copy[col] - min_value) / (max_value - min_value)
        X = data_copy.to_numpy()
        if X.shape[0] == 0:
            logging.warning("Input data is empty. Skipping prediction.")
            return [None, None, None, None]
        batch_size = X.shape[0]
        num_features = X.shape[1]
        X = X.reshape(batch_size, num_features, 1)
        predictions = sess.run(None, {input_name: X.astype(np.float32)})[0]
    return [predictions, data, data_exfil_toPredict, data_value_count, key_to_raise_dos_alert]

#Create JSON files for unsupressed alerts other than Exfiltration
def make_predictions(predictions, data, dos_key):
    flag = 0
    prediction_index = config_loader_object.attack_types
    prediction_index.sort()
    now = datetime.now()
    timestamp = now.strftime("%Y%m%d%H%M%S%f")
    report_filename = f"file-{timestamp}.json"
    report_path = os.path.join(config_loader_object.dnn_raw_alerts_path, report_filename)

    count = 0
    indices = []
    for index, values in data.iterrows():
        indices.append(index)
    for prediction in predictions:
        src_ip = data[str_src_ip][indices[count]]
        dst_ip = data[str_dst_ip][indices[count]]
        session_id = data[str_sesion_id][indices[count]]
        dpi_protocol = data[str_dpi_protocol][indices[count]]
        protocol = data[str_protocol][indices[count]]
        start_time_str = data[str_start_time_str][indices[count]]
        ip_protocol = data[str_ip_protocol][indices[count]]
        src_port = int(data[str_src_port][indices[count]])
        dst_port = int(data[str_dst_port][indices[count]])
        server_entropy = data[str_server_entropy][indices[count]]
        client_entropy = data[str_client_entropy][indices[count]]
        src_host = data[str_src_host][indices[count]]
        dst_host = data[str_dst_host][indices[count]]

        count = count + 1
        dos_key_compare=f'{dpi_protocol.lower().strip()}_{src_ip.lower().strip()}_{dst_ip.lower().strip()}_{dst_port}'
        dos_key_compare = dos_key_compare.lower().strip()

        class_probability_sum = {class_name: 0.0 for class_name in prediction_index}
        sorted_indices = np.argsort(prediction)[::-1]
        for i in sorted_indices:
            class_name = prediction_index[i]
            probability = prediction[i]
            class_probability_sum[class_name] = probability

        sorted_classes = sorted(class_probability_sum.items(), key=lambda x: x[1], reverse=True)
        sorted_classes = [item for item in sorted_classes if item[0] not in config_loader_object.to_exclude]
        class_detected = []
        final_pred = []

        if(dos_key == dos_key_compare):
            class_detected.append(str_attack_type_dos)
            final_pred.append((str_attack_type_dos, 0.98))
        else:
            for class_name, probability_sum in sorted_classes[0:1]:
                class_detected.append(class_name)
                final_pred.append((class_name, probability_sum))
        if("Normal" in class_detected):
            continue
        for index_value in range (0,len(class_detected)):
            Asset_Factor = dnnutil_object.get_asset_factor_by_src_ip(src_ip)
            risk_score,severity,json_dict = dnnutil_object.get_risk_severity_alert_dictionary(class_detected,index_value,session_id,dpi_protocol,protocol,start_time_str,src_ip,Asset_Factor,dst_ip,ip_protocol,src_port,
                                       dst_port,final_pred,server_entropy,client_entropy, src_host, dst_host)
            if(final_pred[index_value][1]*100 > config_loader_object.threshold[class_detected[index_value]]):
                flag = 1
                if(os.path.exists(report_path)):
                    if(risk_score >= config_loader_object.risk_score_threshold[class_detected[index_value]] and severity in config_loader_object.severity_threshold):
                        with open(report_path, 'a') as outfile:
                            json_object = json.dumps(json_dict,indent = None)
                            outfile.write(json_object+'\n')
                else:
                    if(risk_score >= config_loader_object.risk_score_threshold[class_detected[index_value]] and severity in config_loader_object.severity_threshold):
                        with open(report_path, 'w') as outfile:
                            json_object = json.dumps(json_dict, indent=None)
                            outfile.write(json_object+'\n')

    if(flag == 1):
        return report_path
    else:
        return 0


#Apply Suppression measures
'''
1) No alert raised in the last 24 hrs from same src_ip, attack category / dst_ip, attack_category combination
2) Whitelisted Records
3) For same keys in alerts for single parquet file, alert is raised for session with highest probability
4) IP class wise supression like for Exfiltration if dst_ip is private, alert is supressed
5) Severity wise
6) Attack classes excluded from config
'''
def apply_suppression(input_file, data_value_count):
    json_records = []
    with open(input_file, 'r') as file:
        for line in file:
            try:
                json_records.append(json.loads(line))
            except json.JSONDecodeError as e:
                continue
    unique_records = {}
    unique_records_count = {}

    unique_records_valid = {}
    json_objects_existing = dnnutil_object.extract_json_objects_from_dir(config_loader_object.dnn_alerts_path)
    unique_records_existing = {}
    for record in json_objects_existing:
        src_ip,dst_ip,alert_category,score,srcIP,dstIP,is_src_private,is_dst_private,dpi_protocol_val = dnnutil_object.get_details(record)
        unique_key = f"{dst_ip}_{alert_category}"
        unique_records_existing[unique_key]=record
        unique_key = f"{src_ip}_{alert_category}"
        unique_records_existing[unique_key]=record

    for record in json_records:
        src_ip,dst_ip,alert_category,score,srcIP,dstIP,is_src_private,is_dst_private,dpi_protocol_val = dnnutil_object.get_details(record)
        alert_category_report = ''
        alert_category_mapping = {
            'str_attack_type_fuzzer': 'str_attack_type_initial_access',
            'str_attack_type_analysis': 'str_attack_type_discovery',
            'str_attack_type_worm': 'str_attack_type_lateral_movement',
            'str_attack_type_exploit': 'str_attack_type_execution',
            'str_attack_type_shellcode': 'str_attack_type_execution',
            'str_attack_type_man_in_the_middle': 'str_attack_type_privilege_escalation',
            'DoS': 'Impact',
            'str_attack_type_dns_exfiltration': 'str_attack_type_exfiltration',
        }
        alert_category_report = alert_category_mapping.get(alert_category, None)

        if alert_category_report is None:
            alert_category_report = alert_category

        unique_key = f"{dst_ip}_{alert_category_report}"
        if unique_key in unique_records_existing:
            continue
        unique_key = f"{src_ip}_{alert_category_report}"
        if unique_key in unique_records_existing:
            continue

        if not(is_src_private) or not(is_dst_private):
            unique_key = f"{src_ip if not(is_src_private) else dst_ip}_{alert_category}"
        if is_src_private and is_dst_private:
            unique_key = f"{src_ip}_{alert_category}"

        if(alert_category != str_attack_type_dos):
            if unique_key in unique_records:
                unique_records[unique_key][str_score] = max(unique_records[unique_key][str_score], score)
                unique_records_count[unique_key] = unique_records_count[unique_key] + 1
            else:
                unique_records[unique_key] = record
                unique_records_count[unique_key]=1
        else:
            unique_key = f"{src_ip}_{alert_category}_{dst_ip}"
            if unique_key in unique_records:
                unique_records[unique_key][str_score] = max(unique_records[unique_key][str_score], score)
                unique_records_count[unique_key] = unique_records_count[unique_key] + 1
            else:
                unique_records[unique_key] = record
                unique_records_count[unique_key]=1

    now = datetime.now()
    timestamp = now.strftime("%Y%m%d%H%M%S")
    report_filename_S = f"file-{timestamp}.json"
    report_path_S = os.path.join(config_loader_object.dnn_alerts_path, report_filename_S)

    for key, values in unique_records_count.items():
        attack_class_detected=key.split("_")[1]
        session_details_data_record = unique_records[key]
        session_details_src_ip=session_details_data_record[str_match_body][str_network][str_src_ip]
        session_details_dst_ip=session_details_data_record[str_match_body][str_network][str_dst_ip]
        session_details_dpi_protocol=session_details_data_record[str_match_body][str_session][str_dpi_protocol]
        unique_records_count_key=f'{session_details_dpi_protocol.lower().strip()}_{session_details_src_ip.lower().strip()}_{session_details_dst_ip.lower().strip()}'
        unique_records_count_key=unique_records_count_key.lower().strip()

        try:
            freq_of_session=data_value_count[unique_records_count_key]
            if(freq_of_session > config_loader_object.attack_frequency_threshold[attack_class_detected]):
                unique_records_valid[key] = unique_records[key]

        except KeyError:
            logging.error('A Key Error Has Occured!!')
            with open('/usr/local/bin/mldnn/error_debug.txt', "a") as error_file:
                error_message = f"KeyError: {unique_records_count_key} not found in data_value_count dictionary\n"
                error_message += f"data_value_count: {data_value_count}\n\n"
                error_file.write(error_message)

    unique_records_list = list(unique_records_valid.values())

    unique_records_dict = {}
    for record in unique_records_list:
        src_ip = record[str_match_body][str_network][str_src_ip]
        risk_score = record[str_risk_score]
        if src_ip in unique_records_dict:
            if risk_score > unique_records_dict[src_ip][str_risk_score]:
                unique_records_dict[src_ip] = record
        else:
            unique_records_dict[src_ip] = record

    unique_records_list_tmp = list(unique_records_dict.values())
    unique_records_list = unique_records_list_tmp
    filtered_records_list = []
    if(config_loader_object.is_whitelist_enabled == 1):
        whitelist_lines = []
        with open(config_loader_object.whitelist_file_path, 'r') as file:
            for line in file:
                try:
                    json_data = json.loads(line)
                    whitelist_lines.append(json_data)
                except json.JSONDecodeError as e:
                    continue

        for record in unique_records_list:
            hour, src_ip, src_port, dst_ip, dst_port, session_protocol, dpi_protocol, category, severity, ssl_server_name, host_name = dnnutil_object.get_whitelist_details(record, db_ip, db_user, db_password)
            is_whitelisted = False
            alert_name = record[str_rulename]
            domain_name = ""
            if str_domain_name in record:
                domain_name = record[str_domain_name]
            whitelist_type = ""
            if alert_name == "ML DNN Alert":
                whitelist_type = "ML DNN"
            if alert_name == "ML DNS Alert":
                whitelist_type = "ML DNS"

            for line in whitelist_lines:
                if whitelist_type in line['type'] and line["is_enable"] == True:
                    all_conditions_match = True

                    for condition in line['condition']:
                        match_field = condition['match_field']
                        match_type = condition['match_type']
                        match_value = condition['match_value']
                        if not isinstance(match_value, list):
                            match_value = [match_value]

                        condition_matched = False

                        # Handle hour range or single value
                        if match_field == 'hour':
                            current_hour = int(hour)
                            if match_type == 'equals':
                                for val in match_value:
                                    if '-' in str(val):
                                        start_hour, end_hour = map(int, val.split('-'))
                                        if start_hour <= current_hour <= end_hour:
                                            condition_matched = True
                                            break
                                    elif int(val) == current_hour:
                                        condition_matched = True
                                        break
                            elif match_type == 'not equals':
                                condition_matched = True
                                for val in match_value:
                                    if '-' in str(val):
                                        start_hour, end_hour = map(int, val.split('-'))
                                        if start_hour <= current_hour <= end_hour:
                                            condition_matched = False
                                            break
                                    elif int(val) == current_hour:
                                        condition_matched = False
                                        break

                        # Handle IP fields (src_ip, dst_ip)
                        if match_field in ['src_ip', 'dst_ip']:
                            ip_to_check = src_ip if match_field == 'src_ip' else dst_ip
                            if match_type == 'equals':
                                for val in match_value:
                                    if '/' in str(val):  # IP range
                                        import ipaddress
                                        try:
                                            network = ipaddress.ip_network(val)
                                            ip_addr = ipaddress.ip_address(ip_to_check)
                                            if ip_addr in network:
                                                condition_matched = True
                                                break
                                        except ValueError:
                                            continue
                                    elif ip_to_check == val:  # Single IP
                                        condition_matched = True
                                        break
                            elif match_type == 'not equals':
                                condition_matched = True
                                for val in match_value:
                                    if '/' in str(val):  # IP range
                                        import ipaddress
                                        try:
                                            network = ipaddress.ip_network(val)
                                            ip_addr = ipaddress.ip_address(ip_to_check)
                                            if ip_addr in network:
                                                condition_matched = False
                                                break
                                        except ValueError:
                                            continue
                                    elif ip_to_check == val:  # Single IP
                                        condition_matched = False
                                        break

                        # Handle port fields (src_port, dst_port)
                        if match_field in ['src_port', 'dst_port']:
                            port_to_check = int(src_port if match_field == 'src_port' else dst_port)
                            if match_type == 'equals':
                                for val in match_value:
                                    if '-' in str(val):
                                        start_port, end_port = map(int, val.split('-'))
                                        if start_port <= port_to_check <= end_port:
                                            condition_matched = True
                                            break
                                    elif int(val) == port_to_check:
                                        condition_matched = True
                                        break
                            elif match_type == 'not equals':
                                condition_matched = True
                                for val in match_value:
                                    if '-' in str(val):
                                        start_port, end_port = map(int, val.split('-'))
                                        if start_port <= port_to_check <= end_port:
                                            condition_matched = False
                                            break
                                    elif int(val) == port_to_check:
                                        condition_matched = False
                                        break

                        # Handle wildcard matching fields
                        if whitelist_type == "ML DNS":
                            match_fields = ['tld', 'session_protocol']
                        if whitelist_type == "ML DNN":
                            match_fields = ['dpi_protocol', 'payload.ssl_server_name', 'network.detected_names', 'session_protocol']

                        if match_field in match_fields:
                            field_value = {
                                'dpi_protocol': dpi_protocol,
                                'payload.ssl_server_name': ssl_server_name,
                                'network.detected_names': host_name,
                                'session_protocol': session_protocol,
                                'tld': domain_name
                            }.get(match_field)

                            if field_value is not None:
                                if match_type == 'wildcard':
                                    condition_matched = any(fnmatch.fnmatch(str(field_value).lower(), str(val).lower()) for val in match_value)
                                elif match_type == 'does not match wildcard':
                                    condition_matched = all(not fnmatch.fnmatch(str(field_value).lower(), str(val).lower()) for val in match_value)
                                elif match_type == 'equals':
                                    condition_matched = str(field_value).lower() in map(lambda x: str(x).lower(), match_value)
                                elif match_type == 'not equals':
                                    condition_matched = str(field_value).lower() not in map(lambda x: str(x).lower(), match_value)
                        # Handle category and severity
                        #logging.info(f'{match_field}')
                        if match_field in ['category', 'severity']:
                            field_value = category if match_field == 'category' else severity
                            if match_type == 'equals':
                                condition_matched = str(field_value).lower() in map(lambda x: str(x).lower(), match_value)
                            elif match_type == 'not equals':
                                condition_matched = str(field_value).lower() not in map(lambda x: str(x).lower(), match_value)

                        if not condition_matched:
                            all_conditions_match = False
                            break
                    if all_conditions_match:
                        is_whitelisted = True
                        break
                    else:
                        continue

            if not is_whitelisted:
                filtered_records_list.append(record)

    else:
        filtered_records_list = unique_records_list
    alert_category_wise_filtration = []
    for record in filtered_records_list:
        if(record[str_alert_category] == str_attack_type_generic):
            continue
        if(record[str_alert_category] == str_attack_type_lateral_movement):
            if(record[str_match_body][str_session][str_dpi_protocol] not in lateral_movement_protocols):
                continue
        if(config_loader_object.enable_ip_class_wise_suppression == 1):
            if(not(record[str_alert_category] == str_attack_type_dns_exfiltration or record[str_alert_category] == str_attack_type_exfiltration)):
                dst_ip=record[str_match_body][str_network][str_dst_ip]
                if('.' in dst_ip):
                    dstIP = dst_ip.split(".")
                    is_dst_private = dst_ip.startswith("192.168.") or dst_ip.startswith("10.") or (dstIP[0] == "172" and int(dstIP[1]) >= 16 and int(dstIP[1]) <=31)
                    if(not is_dst_private):
                        continue

        if record[str_alert_category] == str_attack_type_fuzzer:
            record[str_alert_category] = str_attack_type_initial_access
        elif record[str_alert_category] == str_attack_type_analysis:
            record[str_alert_category] = str_attack_type_discovery
        elif record[str_alert_category] == str_attack_type_worm:
            record[str_alert_category] = str_attack_type_lateral_movement
        elif record[str_alert_category] == str_attack_type_exploit or record[str_alert_category] == str_attack_type_shellcode:
            record[str_alert_category] = str_attack_type_execution
        elif record[str_alert_category] == str_attack_type_man_in_the_middle:
            record[str_alert_category] = str_attack_type_privilege_escalation
        elif record[str_alert_category] == str_attack_type_dos:
            record[str_alert_category] = str_attack_type_impact
        elif record[str_alert_category] == str_attack_type_dns_exfiltration:
            record[str_alert_category] = str_attack_type_exfiltration

        alert_category_wise_filtration.append(record)

    filtered_records_list=alert_category_wise_filtration

    logging.info(f'{filtered_records_list}')
    if not filtered_records_list:
        return
    with open(report_path_S, 'w') as outfile:
        for record in filtered_records_list:
            json.dump(record, outfile)
            outfile.write('\n')
#Process a parquet file by running it through DNN + iForest and then apply supression
def process_parquet_file(parquet_file):
    try:
        model_file_path = config_loader_object.dnn_model_path
        logging.info(f"DNN is processing the parquet file: {parquet_file}")
        file_result = make_parquet_predictions(model_file_path, [parquet_file])
        predictions = file_result[0]
        data = file_result[1]
        data_value_count = file_result[3]
        if data is None or data.empty:
            return
        dos_key = file_result[4]
        report_path = make_predictions(predictions, data, dos_key)

        logging.info(f"Report path is: {report_path}")
        if report_path != 0:
            logging.info("Suppressing the session predictions")
            apply_suppression(report_path, data_value_count)

    except Exception as e:
        tb_str = traceback.format_exc()
        logging.error(f"EXCEPTION OCCURRED: {str(e)}\n{tb_str}")
        return

def ignoreVPS(domain):
    # Return the rest of domain after ignoring the Valid Public Suffixes:
    psl = PublicSuffixList()
    validPublicSuffix = '.' + psl.publicsuffix(domain)
    if len(validPublicSuffix) < len(domain):
         # If it has VPS
        subString = domain[0: domain.index(validPublicSuffix)]
    elif len(validPublicSuffix) == len(domain):
        return 0
    else:
        # If not
        subString = domain

    return subString


def domain_length(domain):
  # Generate Domain Name Length (DNL)
  return len(domain)

def subdomains_number(domain):
  # Generate Number of Subdomains (NoS)
  subdomain = ignoreVPS(domain)
  return (subdomain.count('.') + 1)

def subdomain_length_mean(domain):
  # enerate Subdomain Length Mean (SLM)
  subdomain = ignoreVPS(domain)
  result = (len(subdomain) - subdomain.count('.')) / (subdomain.count('.') + 1)
  return result

def has_www_prefix(domain):
  # Generate Has www Prefix (HwP)
  if domain.split('.')[0] == 'www':
    return 1
  else:
    return 0

def has_hvltd(domain, topLevelDomain):

  #print("topLevelDomain loaded!")
  # Generate Has a Valid Top Level Domain (HVTLD)
  if domain.split('.')[len(domain.split('.')) - 1].upper() in topLevelDomain:
    return 1
  else:
    return 0

def contains_single_character_subdomain(domain):
  # Generate Contains Single-Character Subdomain (CSCS)
  domain = ignoreVPS(domain)
  str_split = domain.split('.')
  minLength = len(str_split[0])
  for i in range(0, len(str_split) - 1):
      minLength = len(str_split[i]) if len(str_split[i]) < minLength else minLength
  if minLength == 1:
    return 1
  else:
    return 0

def contains_TLD_subdomain(domain, topLevelDomain):
  # Generate Contains TLD as Subdomain (CTS)
  subdomain = ignoreVPS(domain)
  str_split = subdomain.split('.')
  for i in range(0, len(str_split) - 1):
        if str_split[i].upper() in topLevelDomain:
            return 1
  return 0

def underscore_ratio(domain):
  # Generate Underscore Ratio (UR) on dataset
  subString = ignoreVPS(domain)
  result = subString.count('_') / (len(subString) - subString.count('.'))
  return result

def contains_IP_address(domain):
  # Generate Contains IP Address (CIPA) on datasetx
    splitSet = domain.split('.')
    for element in splitSet:
        if(re.match("\d+", element)) == None:
            return 0
    return 1

def contains_digit(domain):
  """
   Contains Digits
  """
  subdomain = ignoreVPS(domain)
  for item in subdomain:
    if item.isdigit():
      return 1
  return 0

def vowel_ratio(domain):
  """
  calculate Vowel Ratio
  """
  VOWELS = set('aeiou')
  v_counter = 0
  a_counter = 0
  subdomain = ignoreVPS(domain)
  for item in subdomain:
    if item.isalpha():
      a_counter+=1
      if item in VOWELS:
        v_counter+=1
  if a_counter>1:
    ratio = v_counter/a_counter
    return ratio

def digit_ratio(domain):
  """
  calculate digit ratio
  """
  d_counter = 0
  counter = 0
  subdomain = ignoreVPS(domain)
  for item in subdomain:
    if item.isalpha() or item.isdigit():
      counter+=1
      if item.isdigit():
        d_counter+=1
  if counter>1:
    ratio = d_counter/counter
    return ratio

def prc_rrc(domain):
  """
  calculate the Ratio of Repeated Characters in a subdomain
  """
  subdomain = ignoreVPS(domain)
  subdomain = re.sub("[.]", "", subdomain)
  char_num=0
  repeated_char_num=0
  d = collections.defaultdict(int)
  for c in list(subdomain):
      d[c] += 1
  for item in d:
    char_num +=1
    if d[item]>1:
      repeated_char_num +=1
  ratio = repeated_char_num/char_num
  return ratio

def prc_rcc(domain):
  """
  calculate the Ratio of Consecutive Consonants
  """
  VOWELS = set('aeiou')
  counter = 0
  cons_counter=0
  subdomain = ignoreVPS(domain)
  for item in subdomain:
    i = 0
    if item.isalpha() and item not in VOWELS:
      counter+=1
    else:
      if counter>1:
        cons_counter+=counter
      counter=0
    i+=1
  if i==len(subdomain) and counter>1:
    cons_counter+=counter
  ratio = cons_counter/len(subdomain)
  return ratio

def prc_rcd(domain):
  """
  calculate the ratio of consecutive digits
  """
  counter = 0
  digit_counter=0
  subdomain = ignoreVPS(domain)
  for item in subdomain:
    i = 0
    if item.isdigit():
      counter+=1
    else:
      if counter>1:
        digit_counter+=counter
      counter=0
    i+=1
  if i==len(subdomain) and counter>1:
    digit_counter+=counter
  ratio = digit_counter/len(subdomain)
  return ratio

def prc_entropy(domain):
    """
    calculate the entropy of subdomain
    :param domain_str: subdomain
    :return: the value of entropy
    """
    subdomain = ignoreVPS(domain)
    # get probability of chars in string
    prob = [float(subdomain.count(c)) / len(subdomain) for c in dict.fromkeys(list(subdomain))]

    # calculate the entropy
    entropy = - sum([p * math.log(p) / math.log(2.0) for p in prob])
    return entropy


def load_topLevelDomain():
  topLevelDomain = []
  with open(config_loader_object.tld_list_path, 'r') as content:
      for line in content:
          topLevelDomain.append((line.strip('\n')))
  return topLevelDomain


def extract_features(df):
  topLevelDomain = load_topLevelDomain()
  df['raw_domain_name'] = df['dns_name'].apply(lambda x: ignoreVPS(x))
  df['DNL'] = df['raw_domain_name'].apply(lambda x: domain_length(x))
  df['NoS'] = df['raw_domain_name'].apply(lambda x: subdomains_number(x))
  df['SLM'] = df['raw_domain_name'].apply(lambda x: subdomain_length_mean(x))
  df['HwP'] = df['raw_domain_name'].apply(lambda x: has_www_prefix(x))
  df['HVTLD'] = df['raw_domain_name'].apply(lambda x: has_hvltd(x, topLevelDomain))
  df['CSCS'] = df['raw_domain_name'].apply(lambda x: contains_single_character_subdomain(x))
  df['CTS'] = df['raw_domain_name'].apply(lambda x: contains_TLD_subdomain(x, topLevelDomain))
  df['UR'] = df['raw_domain_name'].apply(lambda x: underscore_ratio(x))
  df['CIPA'] = df['raw_domain_name'].apply(lambda x: contains_IP_address(x))
  df['contains_digit']= df['raw_domain_name'].apply(lambda x:contains_digit(x))
  df['vowel_ratio']= df['raw_domain_name'].apply(lambda x:vowel_ratio(x))
  df['digit_ratio']= df['raw_domain_name'].apply(lambda x:digit_ratio(x))
  df['RRC']= df['raw_domain_name'].apply(lambda x:prc_rrc(x))
  df['RCC']= df['raw_domain_name'].apply(lambda x:prc_rcc(x))
  df['RCD']= df['raw_domain_name'].apply(lambda x:prc_rcd(x))
  df['Entropy']= df['raw_domain_name'].apply(lambda x:prc_entropy(x))
  return df
def create_word_dataframe():
    try:
        word_dataframe = pd.read_csv('/usr/local/etc/dictionaries/dnn/words.txt',names=['word'], header=None, dtype={'word': str}, encoding='utf-8')
        word_dataframe = word_dataframe[word_dataframe['word'].map(lambda x: str(x).isalpha())]
        word_dataframe = word_dataframe.applymap(lambda x: str(x).strip().lower())
        word_dataframe = word_dataframe.dropna()
        word_dataframe = word_dataframe.drop_duplicates()

    except Exception as e:
        pass

    return word_dataframe
def process_dns_data(data):
    spark = None
    try:
        word_dataframe = create_word_dataframe()
        inputCols = ["DNL", "NoS", "SLM", "HwP", "HVTLD", "CSCS", "CTS", "UR", "CIPA",
                    "Entropy", "RRC", "RCC", "RCD", "contains_digit", "vowel_ratio", "digit_ratio"]

        data = data.dropna()

        if(config_loader_object.filter_top_1m == 1):
            data = data[~data["dns_name"].isin(top_1m_domain_list, case=False)]
        data['dns_name'] = data['dns_name'].apply(lambda x: x.lower() if isinstance(x, str) else x)
        data = data[~data['dns_name'].str.contains('.local', case=False)]
        processed_df = extract_features(data)
        # N-gram Feature Extraction
        alexa_vc = CountVectorizer(analyzer='char', ngram_range=(3, 5), min_df=1e-4, max_df=1.0)
        dict_vc = CountVectorizer(analyzer='char', ngram_range=(3, 5), min_df=1e-5, max_df=1.0)

        alexa_counts_matrix = alexa_vc.fit_transform(processed_df['raw_domain_name'])
        dict_counts_matrix = dict_vc.fit_transform(word_dataframe['word'])

        alexa_counts = np.log10(alexa_counts_matrix.sum(axis=0).getA1())
        dict_counts = np.log10(dict_counts_matrix.sum(axis=0).getA1())

        # Add N-gram scores to the DataFrame
        processed_df['alexa_grams'] = alexa_counts * alexa_vc.transform(processed_df['raw_domain_name']).T
        processed_df['word_grams'] = dict_counts * dict_vc.transform(processed_df['raw_domain_name']).T

        spark = SparkSession.builder.appName("DGA Detection Optimization").config("spark.port.maxRetries", "100").getOrCreate()


        # Convert to Spark DataFrame
        test_df = spark.createDataFrame(processed_df)
        test_df = test_df.select(*inputCols, "alexa_grams", "word_grams")

        # Load the model and make predictions
        model = PipelineModel.load(config_loader_object.dga_model_path)
        predictions = model.transform(test_df)
        predictions = predictions.select("prediction")

        original_df = spark.createDataFrame(processed_df)
        original_df_with_index = original_df.withColumn("index", F.monotonically_increasing_id())
        predictions_with_index = predictions.withColumn("index", F.monotonically_increasing_id())
        original_df = original_df_with_index.join(predictions_with_index, "index").drop("index")

        # Filter and log results
        filtered_df = original_df.filter(F.col("prediction") == 0)
        filtered_data = filtered_df.toPandas()
        logging.info(f'{filtered_data}')
        spark.stop()

        data_value_count = {}
        for index, row in filtered_data.iterrows():
            key = f'{row[str_dpi_protocol].lower().strip()}_{row[str_src_ip].lower().strip()}_{row[str_dst_ip].lower().strip()}'
            key = key.lower().strip()
            if key in data_value_count:
                data_value_count[key] += 1
            else:
                data_value_count[key] = 1
        now = datetime.now()
        timestamp = now.strftime("%Y%m%d%H%M%S%f")
        report_filename = f"DNS-file-{timestamp}.json"
        report_path = os.path.join(config_loader_object.dnn_raw_alerts_path, report_filename)
        flag = 0
        for index,row in filtered_data.iterrows():
            source_ip_addr = row[str_src_ip]
            destination_ip_addr = row[str_dst_ip]
            class_detected = "Command and Control"
            score = 100
            session_id = row[str_sesion_id]
            dpi_protocol = row[str_dpi_protocol]
            protocol = row[str_protocol]
            start_time_str = row[str_start_time_str]
            ip_protocol=row[str_ip_protocol]
            src_port=row[str_src_port]
            dst_port=row[str_dst_port]
            server_entropy=row[str_server_entropy]
            client_entropy=row[str_client_entropy]
            src_host = row[str_src_host]
            dst_host = row[str_dst_host]
            Asset_Factor = dnnutil_object.get_asset_factor_by_src_ip(source_ip_addr)
            domain_name = row[str_dns_name]
            rule = "ML DNS Alert"
            risk_score, severity, json_dict = dnnutil_object.get_risk_severity_alert_dictionary_by_type(class_detected, score, session_id, dpi_protocol, protocol, start_time_str, source_ip_addr, Asset_Factor, destination_ip_addr, ip_protocol, src_port, dst_port, server_entropy, client_entropy, rule, domain_name, src_host, dst_host)
            if(os.path.exists(report_path)):
                if(risk_score >= config_loader_object.risk_score_threshold[class_detected] and severity in config_loader_object.severity_threshold):
                    with open(report_path, 'a') as outfile:
                        json_object = json.dumps(json_dict,indent = None)
                        outfile.write(json_object+'\n')
            else:
                flag = 1
                if(risk_score >= config_loader_object.risk_score_threshold[class_detected] and severity in config_loader_object.severity_threshold):
                    with open(report_path, 'w') as outfile:
                        json_object = json.dumps(json_dict, indent=None)
                        outfile.write(json_object+'\n')
        if(flag == 1):
            apply_suppression(report_path, data_value_count)
    except Exception as e:
        logging.error(f"Unexpected error: {str(e)}")
        traceback.print_exc()
    finally:
        if spark:
            try:
                spark.stop()
                logging.info("Spark session closed successfully in process_dns_data")
            except Exception as e:
                logging.error(f"Error closing Spark session in process_dns_data: {str(e)}")




   


def process_parquet_files(parquet_files):
    with concurrent.futures.ProcessPoolExecutor(max_workers=config_loader_object.dnn_prediction_threads) as executor:
        executor.map(process_parquet_file, parquet_files)

if __name__ == "__main__":
    try:
        while True:
            try:
                #If unsupressed alert storage is off delete all unsupressed results, else retained for 30 minutes (Can be configured)
                if(config_loader_object.enable_unsuppressed_alerts_storage == 0):
                    raw_alert_files = [os.path.join(config_loader_object.dnn_raw_alerts_path, file) for file in os.listdir(config_loader_object.dnn_raw_alerts_path) if file.endswith('.json')]
                    dnnutil_object.remove_files_in_directory(config_loader_object.dnn_raw_alerts_path,raw_alert_files)
                else:
                    older_than_time_window = config_loader_object.unsuppressed_alerts_storage_window_mins
                    raw_alert_files = [os.path.join(config_loader_object.dnn_raw_alerts_path, file) for file in os.listdir(config_loader_object.dnn_raw_alerts_path) if file.endswith('.json')]
                    modified_raw_alert_files = []
                    current_time = time.time()
                    for file_path in raw_alert_files:
                        if os.path.isfile(file_path):
                            file_modification_time = os.path.getmtime(file_path)
                            if current_time - file_modification_time > older_than_time_window * 60:
                                modified_raw_alert_files.append(file_path)
                    dnnutil_object.remove_files_in_directory(config_loader_object.dnn_raw_alerts_path,modified_raw_alert_files)

                parquet_directory = config_loader_object.dnn_input_path
                if(config_loader_object.is_backlog_clear_enabled == 1):
                    backlog_time_window = config_loader_object.backlog_time_window
                    parquet_file_list = [os.path.join(parquet_directory, file) for file in os.listdir(parquet_directory) if file.endswith('.parquet')]
                    current_time = time.time()

                    for file_path in parquet_file_list:
                        if os.path.isfile(file_path):
                            file_modification_time = os.path.getmtime(file_path)
                            if current_time - file_modification_time > backlog_time_window * 60:
                                os.remove(file_path)


                parquet_files = [os.path.join(parquet_directory, file) for file in os.listdir(parquet_directory) if file.endswith('.parquet')]
                parquet_files.sort(key=dnnutil_object.get_file_modification_time)
                if(len(parquet_files)>config_loader_object.dnn_prediction_threads):
                    parquet_files = parquet_files[:config_loader_object.dnn_prediction_threads]
                if parquet_files:
                    logging.info(f'DNN is processing {len(parquet_files)} files!')
                    process_parquet_files(parquet_files)
                    dnnutil_object.remove_files_in_directory(parquet_directory, parquet_files)
                else:
                    time.sleep(2)

            except Exception as e:
                logging.error(f"Unexpected error: {str(e)}")
                traceback.print_exc()
                continue

    except KeyboardInterrupt:
        logging.info("Keyboard interrupt received. Exiting...")
    except Exception as e:
        logging.error(f"Unexpected error: {str(e)}")
        traceback.print_exc()