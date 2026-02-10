#Author: Nilesh Sengupta
'''
This config loader will take the traffic type as the parameter
and appropriately fetch config details from respective config files
'''
from dnn_constant_utils import *
import json
class config_loader:
#Initialize traffic type
    def __init__(self,data_type):
        if(data_type == str_flow_data):
            with open(flow_config_file_path, 'r') as config_file:
                self.config = json.load(config_file)
        else:
            with open(session_config_file_path, 'r') as config_file:
                self.config = json.load(config_file)
#Load the required config variables from config files present in /usr/local/etc/dictionaries/dnn
    def initialize_property(self):
        self.dnn_model_path = self.config["DNN_MODEL_PATH"]
        self.dnn_input_path = self.config["DNN_INPUT_PATH"]
        self.dnn_alerts_path = self.config["DNN_ALERTS_PATH"]
        self.dnn_raw_alerts_path = self.config["DNN_RAW_ALERTS_PATH"]
        self.log_path = self.config["LOG_PATH"]
        self.dns_exfiltration_model_path = self.config["DNS_EXFILTRATION_MODEL_PATH"]
        self.session_exfiltration_model_path = self.config["SESSION_EXFILTRATION_MODEL_PATH"]
        self.attack_types = self.config["DATASET_ATTACK_TYPES"]
        self.drop_columns = self.config["DROP_COLUMNS"]
        self.to_exclude = self.config["TO_EXCLUDE"]
        self.threshold = self.config["ATTACKS_THRESHOLD_LIST"]
        self.dnn_prediction_threads = self.config["DNN_PREDICTION_THREADS"]
        self.alert_impact_factor = self.config["Alert_Impact_Factor"]
        self.severity = self.config["Severity"]
        self.asset_factor = self.config["Asset_Factor"]
        self.cia_factor = self.config["CIA_Factor"]
        self.priority = self.config["Priority"]
        self.risk_score_threshold = self.config["RISK_SCORE_THRESHOLD"]
        self.is_isolation_enabled = self.config["ENABLE_ISOLATION"]

        #HTTP-TUNNEL
        self.http_tunnel_model_path=self.config["HTTP_TUNNEL_MODEL_PATH"]
        self.is_http_tunnel_enabled = self.config["ENABLE_HTTP_TUNNEL"]
        self.http_tunnel_threshold=self.config["HTTP_TUNNEL_THRESHOLD"]

        #HTTPS-TUNNEL
        self.https_tunnel_model_path=self.config["HTTPS_TUNNEL_MODEL_PATH"]
        self.is_https_tunnel_enabled = self.config["ENABLE_HTTPS_TUNNEL"]
        self.https_tunnel_threshold=self.config["HTTPS_TUNNEL_THRESHOLD"]

        #DNS-TUNNEL
        self.dns_tunnel_model_path=self.config["DNS_TUNNEL_MODEL_PATH"]
        self.is_dns_tunnel_enabled = self.config["ENABLE_DNS_TUNNEL"]
        self.dns_tunnel_threshold=self.config["DNS_TUNNEL_THRESHOLD"]
        self.minmax_scaler_model_path=self.config["MINMAX_SCALER_MODEL_PATH"]
        self.std_scaler_model_path=self.config["STD_SCALER_MODEL_PATH"]
        self.setup_config_file=self.config["SETUP_CONFIG_FILE_PATH"]
        with open(self.setup_config_file, "r") as f:
            cfg = json.load(f)
        self.redis_ip=cfg["ml"]["dns"][0]
        self.redis_pass=cfg["ml"]["redis_pass"][0]
        self.redis_port=self.config["REDIS_PORT"]
        self.redis_db=self.config["REDIS_DB"]


        #INTERNET_DARKNET_SCAN
        self.is_darknet_scan_enabled = self.config["ENABLE_DARKNET_SCAN"]
        self.active_ips_path=self.config["ACTIVE_IPS_PATH"]
        self.baseline_days=self.config["BASELINE_DAYS"]
        self.attackprofile_storage_dir=self.config["ATTACKPROFILE_STORAGE_DIR"]
        self.baseline_storage_dir=self.config["BASELINE_STORAGE_DIR"]
        self.alerts_path=self.config["ALERTS_PATH"]
        self.darknet_log_path=self.config["DARKNET_LOG_PATH"]



        #Alert Suppress time is in mins in the config file
        self.alert_suppress_time = self.config["ALERT_SUPPRESS_TIME_WINDOW_MINS"]/60
        self.severity_threshold = self.config["SEVERITY_THRESHOLD"]
        self.whitelist_file_path = self.config["WHITELIST_FILE_PATH"]
        self.is_whitelist_enabled = self.config["IS_WHITELIST_ENABLED"]
        self.asset_factor_file_path = self.config["ASSET_FACTOR_FILE_PATH"]
        self.attack_frequency_threshold = self.config["ATTACK_FREQUENCY_THRESHOLD"]
        self.enable_unsuppressed_alerts_storage = self.config["ENABLE_UNSUPPRESSED_ALERTS_STORAGE"]
        self.unsuppressed_alerts_storage_window_mins = self.config["UNSUPPRESSED_ALERT_STORAGE_WINDOW_MINS"]
        self.is_backlog_clear_enabled = self.config["ENABLE_CLEAR_BACKLOG"]
        self.backlog_time_window = self.config["BACKLOG_TIME_WINDOW_MINS"]
        self.alert_description = self.config["Description"]
        self.normalization_params_file_path = self.config["NORMALIZATION_PARAMS_FILE"]
        self.enable_ip_class_wise_suppression = self.config["ENABLE_IP_CLASS_WISE_SUPPRESSION"]
        self.dnn_cpu_allocation_file = self.config["CPU_ALLOCATION_FILE"]
        self.dos_threshold = self.config["DoS_THRESHOLD"]
        self.dga_model_path = self.config["DGA_MODEL_PATH"]
        self.tld_list_path = self.config["TLD_LIST_PATH"]
        #Load CPU allocation to gather number of CPUs assigned, to calculate ONNX thread count
        #This is done since ONNX does not obey taskset
        with open(self.dnn_cpu_allocation_file, 'r') as cpu_config_file:
            self.cpu_config = json.load(cpu_config_file)
        self.probe_predictor_cores = self.cpu_config["prediction_cpus_probe"]
        self.flow_predictor_cores = self.cpu_config["prediction_cpus_flow"]
        self.exfiltration_threshold = self.config["EXFILTRATION_BYTES_THRESHOLD"]
        self.advanced_whitelist_configuration_file_path = self.config["ADVANCED_WHITELIST_CONFIG_FILE_PATH"]
        self.exfiltration_threshold_dir = self.config["EXFILTRATION_THRESHOLD_DIR"]
        self.top_1m_domains = self.config["TOP_1M_DOMAIN_PATH"]
        self.filter_top_1m = self.config["FILTER_TOP_1M"]
        self.is_alert_rationale_enabled = self.config["ENABLE_ALERT_RATIONALE"]
        self.raise_only_alerts_with_rationale = self.config["RAISE_ONLY_RATIONALE_ALERTS"]
        self.is_dga_enabled = self.config["ENABLE_DGA"]
        self.alert_rationale_time_window_mins = self.config["ALERT_RATIONALE_TIME_WINDOW_MINS"]
        self.agent_ip = self.config["AGENT_IP"]
        self.agent_port = self.config["AGENT_PORT"]
        self.max_tokens = self.config["MAX_TOKENS"]
        self.temperature = self.config["Temperature"]
        self.top_p = self.config["TOP_P"]



        