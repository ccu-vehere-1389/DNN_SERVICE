from pyspark.sql import SparkSession
from pyspark.sql.functions import (
    col, udf, lit, when, count, countDistinct, sum as spark_sum, 
    mean, min as spark_min, max as spark_max, first, collect_set,
    from_unixtime, to_timestamp, window, explode, array, struct
)
from pyspark.sql.types import (
    BooleanType, StringType, IntegerType, DoubleType, 
    StructType, StructField, ArrayType
)
import ipaddress
from datetime import datetime, timedelta
import glob  # NEW: Added for file tracking
import os    # NEW: Added for file deletion
import logging
import shutil
import time
from datetime import datetime, timedelta

from pyspark.sql.functions import (
    col, countDistinct, count, when,
    sum as spark_sum,
    min as spark_min,
    max as spark_max,
    current_date, date_format
)
from pyspark.sql.functions import date_sub, current_date, broadcast,slice as spark_slice
from pyspark.sql.functions import to_timestamp
from dnn_configloader import config_loader
from dnn_constant_utils import *
from dnn_utils import dnnutil

#Creating config loader object for session data
# config_loader_object = config_loader(str_session_data)
# config_loader_object.initialize_property()
#Setup logging
# logging.basicConfig(filename=config_loader_object.log_path, level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

#UDFS
def is_internal_ip(ip):
    """Check if IP is internal (RFC1918)"""
    try:
        if ip is None:
            return False
        return ipaddress.ip_address(str(ip)).is_private
    except:
        return False

def is_noise_ip(ip):
    """Check if IP is multicast, broadcast, link-local"""
    try:
        if ip is None:
            return True
        ip_obj = ipaddress.ip_address(str(ip))
        ip_str = str(ip)
        
        if ip_obj.is_multicast:
            return True
        if ip_obj.version == 6 and ip_obj.is_link_local:
            return True
        if ip_str in ["255.255.255.255"] or ip_str.endswith(".255"):
            return True
        
        return False
    except:
        return True





# Create a spark Session
def create_spark_session(spark):
    if spark is None:
        spark = (SparkSession.builder
                .appName("Internal Darknet Scan Detection")
                .config("spark.submit.pyFiles", "/usr/local/bin/mldnn/darknet_scan_predictor.py,/usr/local/bin/mldnn/dnn_configloader.py,/usr/local/bin/mldnn/dnn_constant_utils.py,/usr/local/bin/mldnn/dnn_utils.py")
                .getOrCreate())
        logging.info("Spark session started for Internal Darknet Scan Detection.")
    return spark

#LOAD active IP
def load_active_ips_spark(spark):

    active_ips_df = spark.read.csv(config_loader_object.active_ips_path, header=True)
    active_col = active_ips_df.columns[0]
    
    # Rename to standard name
    active_ips_df = active_ips_df.withColumnRenamed(active_col, "active_ip")
    
    count = active_ips_df.count()
    logging.info(f" Loaded {count:,} active IPs")
    
    return active_ips_df

#FEATURE ENGG.
def extract_features_spark(data,spark):
#start_time_str, src_ip , dst_ip'dst_port',protocol, ('Total_Fwd_Packets',+ Total_Backward_Packets), "dur", ('stcpb'+, 'dtcpb), 
    data = data[["start_time_str","src_ip","dst_ip","src_mac","dst_port","protocol","Total_Fwd_Packets","Total_Backward_Packets","dur","stcpb","dtcpb","client_tcp_flags",
                    "server_tcp_flags","term_clause","ssl_version","tls_client_fingerprint"]]
    
    df = spark.createDataFrame(data)
    df = df.withColumn(
    "timestamp",
    to_timestamp(col("start_time_str"))
    )
    
    df = df.withColumn(
        "total_packets",
        col("Total_Fwd_Packets") + col("Total_Backward_Packets")
    )

    df = df.withColumn(
        "total_payload_size",
        col("stcpb") + col("dtcpb")
    )

    
    logging.info("Features extracted")

    
    return df


#IP CLASSIFICATION 
def classify_ips_spark(df, active_ips_df):
    is_internal_udf = udf(is_internal_ip, BooleanType())
    is_noise_udf = udf(is_noise_ip, BooleanType())
    
    df = df.withColumn("src_is_internal", is_internal_udf(col("src_ip")))
    df = df.withColumn("dst_is_internal", is_internal_udf(col("dst_ip")))
    df = df.withColumn("dst_is_noise", is_noise_udf(col("dst_ip")))
    
    # Join with active IPs (broadcast for efficiency)
    from pyspark.sql.functions import broadcast
    df = df.join(
        broadcast(active_ips_df.select(col("active_ip").alias("dst_ip_check")).distinct()),
        df["dst_ip"] == col("dst_ip_check"),
        how="left"
    )
    
    df = df.withColumn("dst_is_active", col("dst_ip_check").isNotNull())
    df = df.drop("dst_ip_check")
    
    # TRUE DARK IP = internal + not active + not noise
    df = df.withColumn(
        "is_dark_dst",
        (col("dst_is_internal") == True) &
        (col("dst_is_active") == False) &
        (col("dst_is_noise") == False)
    )
    
    # Cache for performance
    df.cache()
    logging.info("Ip classification completed")
    log_text = df._jdf.showString(10, 0, False)
    logging.info("\n" + log_text)

    return df


#DETECT SCAN PATTERNS
def detect_scan_patterns_spark(df):
    """Identify malicious scanning patterns"""
    # Normalize nulls
    df = df.withColumn("client_flags", when(col("client_tcp_flags").isNull(), "").otherwise(col("client_tcp_flags")))
    df = df.withColumn("server_flags", when(col("server_tcp_flags").isNull(), "").otherwise(col("server_tcp_flags")))
    df = df.withColumn("payload_size", when(col("total_payload_size").isNull(), 0).otherwise(col("total_payload_size")))
    df = df.withColumn("packet_count", when(col("total_packets").isNull(), 0).otherwise(col("total_packets")))
    
    # Pattern 1: SYN Scan
    df = df.withColumn(
        "pattern_syn_scan",
        (col("client_flags") == "S") &
        (col("server_flags") == "") &
        (col("payload_size") == 0) &
        (col("packet_count") <= 3)
    )
    
    # Pattern 2: Connect Scan with RST
    df = df.withColumn(
        "pattern_connect_rst",
        (col("client_flags") == "S") &
        col("server_flags").contains("R") &
        (col("payload_size") == 0) &
        (col("packet_count") <= 4)
    )
    
    # Pattern 3: TLS Probe
    df = df.withColumn(
        "pattern_tls_probe",
        col("ssl_version").isNotNull() &
        col("tls_client_fingerprint").isNull() &
        (col("payload_size") < 1000)
    )
    
    # Pattern 4: UDP Noise
    df = df.withColumn(
        "pattern_udp_noise",
        (col("protocol") == "udp") &
        (col("packet_count") <= 1) &
        (col("payload_size") == 0) &
        (when(col("dur").isNull(), 0).otherwise(col("dur")) < 1)
    )
    
    # ANY malicious pattern
    df = df.withColumn(
        "is_scan_pattern",
        col("pattern_syn_scan") |
        col("pattern_connect_rst") |
        col("pattern_tls_probe") |
        col("pattern_udp_noise")
    )

    df.cache()
    logging.info("Detect_scan_patterns completed")
    log_text = df._jdf.showString(2, 0, False)
    logging.info("\n" + log_text)

    return df

#ALERT CLASSIFICATION
def classify_alerts_spark(df):
    """Classify alerts: A (baseline), B (external→dark), C (internal→dark)"""
    
    
    # A. Baseline traffic | internal→internal| (normal ip so ignore)
    df = df.withColumn(
        "is_baseline",
        col("src_is_internal") &
        col("dst_is_internal") &
        col("dst_is_active")
    )
    
    # B. External → Dark (CRITICAL) #External attacker scanning unused internal IPs
    df = df.withColumn(
        "alert_external_to_dark",
        (col("src_is_internal") == False) &
        col("is_dark_dst") &
        col("is_scan_pattern")
    )
    
    # C. Internal → Dark (needs consistency check) #Internal machine scanning inactive internal IPs
    df = df.withColumn(
        "alert_internal_to_dark",
        col("src_is_internal") &
        col("is_dark_dst") &
        col("is_scan_pattern")
    )
    

    logging.info("Alert classification completed.")
    log_text = df._jdf.showString(2, 0, False)
    logging.info("\n" + log_text)
    
    return df

#BUILD 14-DAY ATTACKER PROFILES
def build_attacker_profiles_spark(df):
    """
    Build attacker behavioral summary per src_ip
    Save daily snapshot under:

        /profiles/date=YYYY-MM-DD/

    Then delete folders older than lookback_days.
    """



    
    logging.info(f"STEP: Building  Attacker Profiles...")
    
    profiles = df.groupBy("src_ip").agg(
        countDistinct("dst_ip").alias("unique_dst_ips"),
        countDistinct("dst_port").alias("unique_dst_ports"),
        count("*").alias("total_sessions"),
        spark_sum(when(col("pattern_syn_scan"), 1).otherwise(0)).alias("syn_scan_count"),
        spark_sum(when(col("is_dark_dst"), 1).otherwise(0)).alias("dark_ip_contacts"),
        spark_sum(when(col("dst_is_active"), 1).otherwise(0)).alias("active_ip_contacts"),
        spark_min("timestamp").alias("first_seen"),
        spark_max("timestamp").alias("last_seen")
    )
    
    # Calculate ratios
    profiles = profiles.withColumn(
        "scan_width",
        col("unique_dst_ips") / col("total_sessions")
    )
    profiles = profiles.withColumn(
        "dark_ratio",
        col("dark_ip_contacts") / col("total_sessions")
    )
    
    profile_count = profiles.count()
    logging.info(f"Built profiles for {profile_count:,} unique src_ips")

    # 3. Write daily partition folder
    # ---------------------------------------------------------
    today_str = datetime.now().strftime("%Y-%m-%d")

    attack_profile_stat_path = f"{config_loader_object.attackprofile_storage_dir}/date={today_str}"

    profiles.write.mode("overwrite").parquet(attack_profile_stat_path)

    logging.info("Profiles saved successfully.")

    # ---------------------------------------------------------
    # 4. Delete folders older than lookback_days
    # ---------------------------------------------------------
    lookback_days=config_loader_object.baseline_days
    cutoff_date = datetime.now() - timedelta(days=lookback_days)

    base_dir = f"{config_loader_object.attackprofile_storage_dir}"

    if os.path.exists(base_dir):

        for folder in os.listdir(base_dir):

            # Expect folder format: date=YYYY-MM-DD
            if folder.startswith("date="):

                folder_date_str = folder.replace("date=", "")

                try:
                    folder_date = datetime.strptime(folder_date_str, "%Y-%m-%d")

                    # Delete if older than cutoff
                    if folder_date < cutoff_date:
                        old_path = os.path.join(base_dir, folder)

                        logging.info(f"Deleting old profile folder: {old_path}")
                        shutil.rmtree(old_path)

                except Exception as e:
                    logging.info(f"Skipping invalid folder {folder}: {e}")

    logging.info("Old profiles cleanup complete.")

   
#BUILD 14-DAY CONSISTENCY BASELINE 
def build_consistency_baseline_spark(df):
    
    

    logging.info(" Building  Consistency Baseline ...")

    df_internal = df.filter((col("src_is_internal") == True) )
    
    baseline = df_internal.groupBy("src_ip").agg(
        collect_set("src_mac").alias("known_macs"),
        collect_set("tls_client_fingerprint").alias("known_tls_fps"),
        countDistinct("dst_ip").alias("typical_dst_count"),
        mean(when(col("is_scan_pattern"), 1).otherwise(0)).alias("typical_scan_ratio"),
        spark_sum(when(col("is_dark_dst"), 1).otherwise(0)).alias("dark_contact_history")
    )
    
    # Apply slice AFTER aggregation to limit to 10 MACs
    baseline = baseline.withColumn("known_macs", spark_slice(col("known_macs"), 1, 10))
    
    # Check if has identity
    from pyspark.sql.functions import size
    baseline = baseline.withColumn(
        "has_identity",
        size(col("known_macs")) > 0
    )
    
    baseline_count = baseline.count()
    logging.info(f"Built baseline for {baseline_count:,} internal hosts")


    today_str = datetime.now().strftime("%Y-%m-%d")

    baseline_stat_path = f"{config_loader_object.baseline_storage_dir}/date={today_str}"

    baseline.write.mode("overwrite").parquet(baseline_stat_path)

    logging.info("Profiles saved successfully.")

    #Delete folders older than lookback_days
    lookback_days=config_loader_object.baseline_days
    cutoff_date = datetime.now() - timedelta(days=lookback_days)

    base_dir = f"{config_loader_object.baseline_storage_dir}"

    if os.path.exists(base_dir):

        for folder in os.listdir(base_dir):

            # Expect folder format: date=YYYY-MM-DD
            if folder.startswith("date="):

                folder_date_str = folder.replace("date=", "")

                try:
                    folder_date = datetime.strptime(folder_date_str, "%Y-%m-%d")

                    # Delete if older than cutoff
                    if folder_date < cutoff_date:
                        old_path = os.path.join(base_dir, folder)

                        logging.info(f"Deleting old baseline folder: {old_path}")
                        shutil.rmtree(old_path)

                except Exception as e:
                    logging.info(f"Skipping invalid folder {folder}: {e}")

    logging.info("Old baseline cleanup complete.")
    
#GENERATE ALERTS
def generate_alerts_spark(df, profiles, baseline):
    """
    Generate final alerts enriched with:

    - 14-day attacker profiles
    - Internal baseline identity consistency

    Saves alerts under:

      /alerts/date=YYYY-MM-DD/
    """

    logging.info("Generating Final Alerts...")

    today_str = datetime.now().strftime("%Y-%m-%d")


    #  External → Darknet Alerts (CRITICAL)
    
    ext_alerts = df.filter(col("alert_external_to_dark") == True)

    # Join with attacker profiles (14-day)
    ext_alerts = ext_alerts.join(
        profiles,
        on="src_ip",
        how="left"
    )

    # Add scan pattern type
    ext_alerts = ext_alerts.withColumn(
        "pattern_type",
        when(col("pattern_syn_scan"), "SYN scan")
        .when(col("pattern_connect_rst"), "Connect/RST scan")
        .when(col("pattern_tls_probe"), "TLS probe")
        .when(col("pattern_udp_noise"), "UDP noise")
        .otherwise("unknown scan")
    )

    # Select enriched output
    ext_alerts = ext_alerts.select(
        lit("EXTERNAL_TO_DARK").alias("alert_type"),
        lit("CRITICAL").alias("severity"),

        col("timestamp"),
        col("src_ip"),
        col("dst_ip"),
        col("dst_port"),

        col("pattern_type"),
        col("payload_size"),

        # Profile enrichment
        col("unique_dst_ips"),
        col("unique_dst_ports"),
        col("syn_scan_count"),
        col("dark_ip_contacts"),
        col("active_ip_contacts"),
        col("scan_width"),

        col("first_seen"),
        col("last_seen")
    )

 
    # Internal → Darknet Alerts (HIGH)
   
    int_alerts = df.filter(col("alert_internal_to_dark") == True)

    # Baseline is usually small → broadcast for fast join
    int_alerts = int_alerts.join(
        broadcast(baseline),
        on="src_ip",
        how="left"
    )

    # Mark anomalous internal hosts
    int_alerts = int_alerts.withColumn(
        "is_anomalous",
        (col("has_identity").isNull()) |
        (col("has_identity") == False) |
        ((col("typical_scan_ratio") < 0.1) & (col("is_scan_pattern") == True))
    )

    # Keep only anomalous
    int_alerts = int_alerts.filter(col("is_anomalous") == True)

    # Add pattern evidence
    int_alerts = int_alerts.withColumn(
        "pattern_type",
        when(col("pattern_syn_scan"), "SYN scan")
        .when(col("pattern_connect_rst"), "Connect/RST scan")
        .when(col("pattern_tls_probe"), "TLS probe")
        .otherwise("unknown scan")
    )

    int_alerts = int_alerts.select(
        lit("INTERNAL_TO_DARK").alias("alert_type"),
        lit("HIGH").alias("severity"),

        col("timestamp"),
        col("src_ip"),
        col("dst_ip"),
        col("dst_port"),

        col("pattern_type"),
        col("payload_size"),

        # Baseline enrichment
        col("has_identity"),
        col("typical_scan_ratio")
    )

 
    #  Combine All Alerts
    
    alerts = ext_alerts.unionByName(
        int_alerts,
        allowMissingColumns=True
    )
    total_alerts = alerts.count()
    ext_count = ext_alerts.count()
    int_count = int_alerts.count()
    
    if total_alerts == 0:
        logging.info("No darknet scan alerts generated. Skipping alert save.")
        return None
    
    logging.info(f" - Generated {total_alerts:,} total alerts")
    logging.info(f" - CRITICAL (External → Dark): {ext_count:,}")
    logging.info(f" - HIGH (Internal → Dark): {int_count:,}")




    # Save Alerts Partitioned by Date

    alerts_path = f"{config_loader_object.alerts_path}/alerts/date={today_str}"
    alerts.write.mode("overwrite") \
        .option("header", True) \
        .csv(alerts_path)

    logging.info("Alerts saved successfully.")

    return alerts


#shutdown spark
def shutdown_spark_session(spark):
    if spark:
        spark.stop() 
    logging.info("spark session shutdown for Internal Darknet Scan...")




def make_darknet_scan_prediction(data):


    if data is None or data.empty:
        logging.warning("data is empty. Skipping.")
        return
    
    # Create Spark session
    spark = None
    spark = create_spark_session(spark)
    
    # Step 1: Load active IPs
    active_ips_df = load_active_ips_spark(spark)

    # Step 3: Extract features
    df = extract_features_spark(data,spark) 

    # Step 4: Classify IPs
    df = classify_ips_spark(df, active_ips_df)
    
    # Step 5: Detect scan patterns
    df = detect_scan_patterns_spark(df)
    
    # Step 6: Classify alerts
    df = classify_alerts_spark(df)
    
    # Step 7: Build attacker profiles
    build_attacker_profiles_spark(df)
    
    # Step 8: Build consistency baseline
    build_consistency_baseline_spark(df)
    
    # Step 9: Generate alerts

    profiles = spark.read.parquet(config_loader_object.attackprofile_storage_dir)
    baseline = spark.read.parquet(config_loader_object.baseline_storage_dir)

    generate_alerts_spark(df,profiles,baseline)
    shutdown_spark_session(spark)




def process_darknet_scan_data(data, CONFIG_LOADER, DNNUTIL):
    print ("Darknety function called")
    # make configure loader and dnnutils as global in this script
    global config_loader_object, dnnutil_object
    config_loader_object = CONFIG_LOADER
    dnnutil_object = DNNUTIL

    
    if config_loader_object.is_darknet_scan_enabled == 1:
        logging.info("Started Draknet_scan_prediction")
        make_darknet_scan_prediction(data)

 