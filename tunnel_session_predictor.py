# Author: Sudipta Dey
# cp /home/sudipta/DNN_SERVICE/tunnel_session_predictor.py /usr/local/bin/mldnn
# cp /home/sudipta/DNN_SERVICE/session_predictor.py /usr/local/bin/mldnn
# cp /home/sudipta/DNN_SERVICE/dnn_configloader.py /usr/local/bin/mldnn
# cp /home/sudipta/DNN_SERVICE/config.json /usr/local/etc/dictionaries/dnn
# mvn clean install && cd target && zip -d ml_dnn_parser-0.0.1.jar META-INF/*.RSA META-INF/*.DSA META-INF/*.SF && cp ml_dnn_parser-0.0.1.jar /usr/local/bin/mldnn/ml_dnn_parser/target/ && cd .. && cp mapping.csv /usr/local/bin/mldnn/ml_dnn_parser/ && systemctl stop mldnn && systemctl start mldnn && journalctl -fu mldnn
#
#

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
import fnmatch
import argparse
import math
import collections
from tld import get_tld
import re
from publicsuffixlist import PublicSuffixList
from typing import Counter
from collections import defaultdict
import os
import pickle
import shutil
from scipy.stats import entropy
import validators
import warnings

from pyspark.sql import SparkSession, DataFrame
from pyspark.sql import functions as F
from pyspark.sql.functions import (
 col, hour, dayofweek, count, lit, avg, expr, date_format, to_timestamp, 
    lower, udf, explode, size, split, lag, rand, when, concat_ws, struct, length
   
)
from pyspark.sql.types import (
    StructType,
    StructField,
    StringType,
    LongType,
    BooleanType,
    DoubleType,
    IntegerType,
    ArrayType,
    MapType,
)
from pyspark.sql.window import Window
from pyspark.ml.feature import (
    MinMaxScaler,
    MinMaxScalerModel,
    StringIndexer,
    StringIndexerModel,
    StandardScaler,
    StandardScalerModel,
    VectorAssembler,
)
from pyspark.ml.classification import (
    RandomForestClassifier,
    RandomForestClassificationModel,
    GBTClassifier,
    NaiveBayes,
)
from pyspark.ml import Pipeline, PipelineModel
from pyspark.ml.evaluation import MulticlassClassificationEvaluator
from pyspark.ml.tuning import CrossValidator, ParamGridBuilder, CrossValidatorModel
from pyspark.ml.functions import vector_to_array

warnings.simplefilter("ignore")
import sys
import os

# Add current directory to Python path for Spark workers
sys.path.insert(0, '/usr/local/bin/mldnn')





def make_http_tunnel_prediction(df_derived, data):

    X_clean = df_derived.replace([np.inf, -np.inf], np.nan)
    valid_idx = X_clean.dropna().index
    X_new = X_clean.loc[valid_idx]

    logging.info(
        f"HTTP tunnel prediction rows: "
        f"original={len(df_derived)}, valid={len(X_new)}"
    )

    # Loading model and preprocessing pipeline
    logging.info("Loading model and preprocessing pipeline.")
    try:
        full_pipeline = joblib.load(config_loader_object.http_tunnel_model_path)

    except FileNotFoundError as e:
        logging.error(f" Model not found: {e}")
        exit(1)
    except Exception as e:
        logging.error(f" Error loading pipeline: {e}")
        exit(1)

    # MAKE PREDICTIONS

    logging.info("Start http_tunnel prediction...")
    try:
        y_pred = full_pipeline.predict(X_new)

        if hasattr(full_pipeline, "predict_proba"):
            y_pred_proba = full_pipeline.predict_proba(X_new)
            logging.info("Prediction probabilities computed")
        else:
            y_pred_proba = None
            logging.error("Model doesn't support probability predictions")
    except Exception as e:

        logging.error(f" Error during prediction: {e}")
        exit(1)

    # Add predictions back to original_data
    data = data.copy()  # to avoid modifying original

    # Initialize defaults for all rows
    data["prediction"] = 0
    data["malicious_score"] = 0.0
    # data["prediction"] = y_pred # bydefault threshold 0.5

    # Assign only to valid rows
    data.loc[valid_idx, "prediction"] = y_pred

    if y_pred_proba is not None:
        data.loc[valid_idx, "malicious_score"] = y_pred_proba[:, 1]

    # Filter only malicious sessions
    threshold = config_loader_object.http_tunnel_threshold
    malicious_sessions = data[(data["malicious_score"] > threshold)]

    # temporal correlation of alerts by dst IP
    if malicious_sessions.empty:
        logging.info(" No malicious sessions detected, skipping alert generation...")
    else:
        logging.info(
            f" Found {len(malicious_sessions)} malicious sessions before temporal filtering"
        )
        # malicious_sessions = http_tunnel_parser.temporal_correlation(malicious_sessions)
        if malicious_sessions.empty:
            logging.info(
                " No malicious sessions detected,after temporal filtering skipping alert generation..."
            )
        else:
            # make_alertgeneration_http_tunnel(malicious_sessions,data)
            logging.info(" Alert generated.Please add alert generation logic...")


def make_https_tunnel_prediction(df_derived, data):

    X_clean = df_derived.replace([np.inf, -np.inf], np.nan)
    valid_idx = X_clean.dropna().index
    X_new = X_clean.loc[valid_idx]

    logging.info(
        f"HTTPS tunnel prediction rows: "
        f"original={len(df_derived)}, valid={len(X_new)}"
    )

    # Loading model and preprocessing pipeline
    logging.info("Loading model and preprocessing pipeline.")
    try:
        full_pipeline = joblib.load(config_loader_object.https_tunnel_model_path)

    except FileNotFoundError as e:
        logging.error(f" Model not found: {e}")
        exit(1)
    except Exception as e:
        logging.error(f" Error loading pipeline: {e}")
        exit(1)

    # MAKE PREDICTIONS

    logging.info("Start https_tunnel prediction...")
    try:
        y_pred = full_pipeline.predict(X_new)

        if hasattr(full_pipeline, "predict_proba"):
            y_pred_proba = full_pipeline.predict_proba(X_new)
            logging.info("Prediction probabilities computed")
        else:
            y_pred_proba = None
            logging.error("Model doesn't support probability predictions")
    except Exception as e:

        logging.error(f" Error during prediction: {e}")
        exit(1)

    # Add predictions back to original_data
    data = data.copy()  # to avoid modifying original

    # Initialize defaults for all rows
    data["prediction"] = 0
    data["malicious_score"] = 0.0

    # Assign only to valid rows
    data.loc[valid_idx, "prediction"] = y_pred

    if y_pred_proba is not None:
        data.loc[valid_idx, "malicious_score"] = y_pred_proba[:, 1]

    # Filter only malicious sessions
    threshold = config_loader_object.https_tunnel_threshold
    malicious_sessions = data[(data["malicious_score"] > threshold)]

    # temporal correlation of alerts by dst IP
    if malicious_sessions.empty:
        logging.info(" No malicious sessions detected, skipping alert generation...")
    else:
        logging.info(
            f" Found {len(malicious_sessions)} https-tunnel activity before temporal filtering"
        )
        # malicious_sessions = http_tunnel_parser.temporal_correlation(malicious_sessions)
        if malicious_sessions.empty:
            logging.info(
                " No https tunnel sessions detected,after temporal filtering skipping alert generation..."
            )
        else:
            # make_alertgeneration_http_tunnel(malicious_sessions,data)
            logging.info(" Alert generated.Please add alert generation logic...")


def safe_div(a, b):
    return np.where(b != 0, a.astype(float) / b.astype(float), 0.0)


def process_http_tunnel_data(data):
    logging.info("HTTP-TUNNEL prediction started...")

    data["Packet_Length_Variance"] = safe_div(
        (
            data["client_pkt_cnt"] * (data["mu_c"] - data["mu"]) ** 2
            + data["server_pkt_cnt"] * (data["mu_s"] - data["mu"]) ** 2
        ),
        data["client_pkt_cnt"] + data["server_pkt_cnt"],
    )

    logging.info(f"{len(data)} rows after http filtering...")

    features = [
        "Flow_Duration",
        "Total_Fwd_Packets",
        "Total_Backward_Packets",
        "backward_vs_forward",
        "Bwd_Packets_Length_Total",
        "Bwd_Packet_Length_Max",
        "Bwd_Packet_Length_Mean",
        "Flow_Bytes_per_s",
        "Flow_IAT_Std",
        "Fwd_IAT_Mean",
        "Bwd_Packets_per_s",
        "Packet_Length_Mean",
        "Packet_Length_Variance",
        "Down_Up_Ratio",
        "Avg_Bwd_Segment_Size",
    ]

    # Select only the required features
    existing_features = [f for f in features if f in data.columns]
    df_derived = data[existing_features].round(2)
    logging.info("Derived  required features for Model ...\n")

    if df_derived is None:
        logging.info(
            " No HTTP rows found after feature extraction. Skipping prediction."
        )
    else:
        make_http_tunnel_prediction(df_derived, data)


def process_https_tunnel_data(data):
    logging.info("HTTPS-TUNNEL prediction started...")
    data["session_duration"] = data["Flow_Duration"]

    logging.info(f"{len(data)} rows after https filtering...")

    features = [
        "Fwd_Pkt_Len_Max",
        "Fwd_IAT_Std",
        "Bwd_IAT_Std",
        "TotLen_Fwd_Pkts",
        "session_duration",
        "Tot_Bwd_Pkts",
        "Fwd_Pkt_Len_mean",
        "Fwd_IAT_Mean",
        "Flow_Packets/s",
        "TotLen_Bwd_Pkts",
        "Flow_IAT_Mean",
        "session_total_bytes",
        "packet_count",
        "FIN_Flag_Cnt",
    ]

    # Select only the required features
    existing_features = [f for f in features if f in data.columns]
    df_derived = data[existing_features].round(2)
    logging.info("Derived  required features for Model ...\n")

    if df_derived is None:
        logging.info(
            " No HTTPS rows found after feature extraction. Skipping prediction."
        )
    else:
        make_https_tunnel_prediction(df_derived, data)


# Create JSON files for unsupressed alerts for http_tunnel
def make_alertgeneration_http_tunnel(malicious_sessions, data):
    flag = 0
    now = datetime.now()
    timestamp = now.strftime("%Y%m%d%H%M%S%f")
    report_filename = f"file-{timestamp}.json"
    report_path = os.path.join(
        config_loader_object.dnn_raw_alerts_path, report_filename
    )

    for index, data in malicious_sessions.iterrows():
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
        score = data["malicious_score"]

        Asset_Factor = dnnutil_object.get_asset_factor_by_src_ip(src_ip)
        risk_score, severity, json_dict = (
            dnnutil_object.create_http_tunnel_alert_dictionary(
                session_id,
                dpi_protocol,
                protocol,
                start_time_str,
                src_ip,
                dst_ip,
                ip_protocol,
                src_port,
                dst_port,
                client_entropy,
                server_entropy,
                src_host,
                dst_host,
                score,
            )
        )
        if os.path.exists(report_path):
            if (
                risk_score
                >= config_loader_object.risk_score_threshold[
                    str_attack_type_exfiltration
                ]
                and severity in config_loader_object.severity_threshold
            ):
                with open(report_path, "a") as outfile:
                    json_object = json.dumps(json_dict, indent=None)
                    outfile.write(json_object + "\n")
        else:
            if (
                risk_score
                >= config_loader_object.risk_score_threshold[
                    str_attack_type_exfiltration
                ]
                and severity in config_loader_object.severity_threshold
            ):
                with open(report_path, "w") as outfile:
                    json_object = json.dumps(json_dict, indent=None)
                    outfile.write(json_object + "\n")
    if flag == 1:
        apply_suppression(report_path)











# SPARK UDFS

def is_valid_domain(domain: str) -> bool:
    try:
        return bool(validators.domain(domain))
    except:
        return False


is_valid_domain_udf = udf(is_valid_domain, BooleanType())


def removeMatchesFromList(domainNameList):
    if domainNameList is None:
        return None
    data_cleaning = [
        ".local",
        ".intranet",
        ".internal",
        ".private",
        ".home",
        ".lan",
        ".arpa",
    ]

    suffixes = data_cleaning
    if suffixes is None or len(suffixes) < 1:
        return domainNameList
    cleanList = [
        domain
        for domain in domainNameList
        if not any(domain.strip().endswith(suffix) for suffix in suffixes)
    ]
    return cleanList if cleanList else None


suffixRemoveUDF = udf(removeMatchesFromList, ArrayType(StringType()))


def preprocess_domain(domain):
    # Handle array<string>

    domain = re.sub(r'^(https?://)?(www\.)?', '', domain)
    domain = re.sub(r'[^a-z0-9-]', '', domain.lower())
    domain = domain.strip('.-')

    return domain


def calculate_trigram_entropy(domains):

    #  Load + broadcast trigram model ONCE
    with open("/usr/local/bin/mldnn/model/tri_gram_model.pkl", "rb") as f:
        model = pickle.load(f)

    TRI_GRAM_COUNTS = model["counts"]
    TOTAL_TRI_GRAMS = model["total"]
    V = model["V"]


    domain = domains

    clean_domain = preprocess_domain(domain)
    n = len(clean_domain)

    if n < 3:
        return 0.0

    entropy_sum = 0.0
    num_tri_grams = n - 2

    for i in range(num_tri_grams):
        tri_gram = clean_domain[i:i+3]
        count = TRI_GRAM_COUNTS.get(tri_gram, 0)
        prob = (count + 1) / (TOTAL_TRI_GRAMS + V)
        #entropy_sum += - math.log2(prob)
        entropy_sum += -prob * math.log2(prob) #old

    return entropy_sum / num_tri_grams

calculate_trigram_entropy_udf=udf(calculate_trigram_entropy, DoubleType())


def get_prediction_probability(probability_vector):
    return float(probability_vector[1]) * 100

get_pred_prob = udf(get_prediction_probability, DoubleType())



# Create a spark Session
def create_spark_session(spark):
    if spark is None:
        spark = (SparkSession.builder
                .appName("DNS Tunneling Detection")
                .config("spark.submit.pyFiles", "/usr/local/bin/mldnn/tunnel_session_predictor.py,/usr/local/bin/mldnn/dnn_configloader.py,/usr/local/bin/mldnn/dnn_constant_utils.py,/usr/local/bin/mldnn/dnn_utils.py")
                .getOrCreate())
        logging.info("Spark session started for tunnel detection.")
    return spark

# clean df
def clean_data(df, spark):

    df = df.dropna(subset=["dns_domain_names"])

    df = df.withColumn("dns_domain_names", suffixRemoveUDF(F.col("dns_domain_names")))

    # df.select("dns_domain_names").show(20, truncate=False)
    #logging.info("Before Explode session count: %d", df.count())

    df = df.select(
        *df.columns, explode(df["dns_domain_names"]).alias("dns_domain_name")
    )
    #logging.info("After Explode session count: %d", df.count())

    df = df.dropna(subset=["dns_domain_name"])

    df = df.withColumn("is_valid_domain", is_valid_domain_udf(col("dns_domain_name")))
    df = df.filter(col("is_valid_domain")).drop("is_valid_domain")

    logging.info("Dataframe cleaning complete.")
    # logging.info(df.columns)

    return df

#Feature Engineering
def create_features(df,spark):
    
    df = df.withColumn("query_length", length(col("dns_domain_name")).cast(IntegerType()))
    df = df.withColumn("num_subdomains", size(split(col("dns_domain_name"), "\\.")).cast(IntegerType()) - 1)
    
    #df = df.withColumn("timestamp", (col("start_time") / 1000).cast("timestamp"))
    # Convert string → timestamp (milliseconds supported)
    df = df.withColumn(
        "timestamp",
        to_timestamp(col("start_time_str"), "yyyy-MM-dd HH:mm:ss.SSS")
    )
    
    
    df = df.withColumn(
        "domain_entropy",
        calculate_trigram_entropy_udf(F.col("dns_domain_name"))
    )
    
    logging.info(f"Feature engineering completed for DNS Tunnel Detection.")
    #logging.info(df.columns)

    df=df.select("dns_domain_name", "domain_entropy","query_length","num_subdomains","session_id","src_ip","timestamp")
    sample_data = df.select("dns_domain_name", "domain_entropy","query_length","num_subdomains","session_id","src_ip","timestamp").limit(10).toPandas()
    logging.info(f"Sample data:\n{sample_data.to_string()}")
   
    return df

# transform features
def transform_features(dns_df,spark):
    dns_df = dns_df.cache()
    # Normalize features
    feature_cols = [
        "query_length", 
        "domain_entropy", 
        "num_subdomains",
    ]

    vector_assembler = VectorAssembler(inputCols=feature_cols, outputCol="features", handleInvalid="skip")
    dns_df = vector_assembler.transform(dns_df)
    minmax_scaler_model = MinMaxScalerModel.load(config_loader_object.minmax_scaler_model_path)
    dns_df = minmax_scaler_model.transform(dns_df)
    all_featues = [
        "scaled_features"
    ]
    vector_assembler = VectorAssembler(inputCols=all_featues, outputCol="all_features", handleInvalid="skip")
    dns_df = vector_assembler.transform(dns_df)
    std_scaler_model = StandardScalerModel.load(config_loader_object.std_scaler_model_path)
    dns_df = std_scaler_model.transform(dns_df)

    logging.info("Feature transformation completed for DNS Tunnel Detection.")
    logging.info(dns_df.columns)

    return dns_df


#Alert supression
def alert_supression_logic(malicious_sessions):
    import redis
    import pandas as pd
    import time
    from pyspark.sql.functions import split, size, expr, concat_ws, col

    # ---------------- REDIS CONFIG ----------------
    REDIS_HOST = config_loader_object.redis_ip
    REDIS_PORT = config_loader_object.redis_port
    REDIS_PASS = config_loader_object.redis_pass
    REDIS_DB = config_loader_object.redis_db

    WINDOW_SEC = 300  # 5 minutes

    r = redis.Redis(
        host=REDIS_HOST,
        port=REDIS_PORT,
        password=REDIS_PASS,
        db=REDIS_DB,
        decode_responses=True
    )

    
    df = malicious_sessions.select(
        "src_ip", "dns_domain_name", "timestamp", "domain_entropy"
    )

    df = df.withColumn("labels", split(col("dns_domain_name"), "\\."))

    df = df.withColumn(
        "sld",
        concat_ws(
            ".",
            expr("labels[size(labels)-2]"),
            expr("labels[size(labels)-1]")
        )
    )
    '''
    df = df.withColumn(
        "subdomain",
        concat_ws(
            ".",
            expr("slice(labels, 1, size(labels)-2)")
        )
    )
    '''
    df = df.withColumn(
        "subdomain",
        when(
            size(col("labels")) > 2,
            concat_ws(".", expr("slice(labels, 1, size(labels)-2)"))
        ).otherwise(lit(""))
    )
    
    df = df.select(
        "timestamp", "src_ip", "sld", "subdomain", "domain_entropy"
    )

    # Convert to Pandas
    pdf = df.toPandas()

    # ---------------- WRITE TO REDIS ----------------
    for _, row in pdf.iterrows():
        src_ip = row["src_ip"]
        sld = row["sld"]
        subdomain = row["subdomain"]

        # Redis key per IP + SLD
        redis_key = f"dns:subs:{src_ip}:{sld}"

        # Add unique subdomain
        r.sadd(redis_key, subdomain)

        # Set / refresh TTL for sliding window
        r.expire(redis_key, WINDOW_SEC)

    logging.info("[REDIS] Completed dump for alert suppression")




#prediction_pipeline
def make_dns_tunnel_prediction(df_final,spark):

    rows = df_final.count()
    cols = len(df_final.columns)
    logging.info(f"dataframe shape: ({rows}, {cols})")

    if rows == 0:
        logging.info("⚠️ No DNS rows found after feature extraction. Skipping prediction.")
        
    else:
        # Loading model and preprocessing pipeline
        logging.info("Loading model and preprocessing pipeline.")
        try:
            loaded_rf_model = RandomForestClassificationModel.load(
                config_loader_object.dns_tunnel_model_path
            )
        except FileNotFoundError as e:
            logging.info(f" Model not found: {e}")
            exit(1)
        except Exception as e:
            logging.info(f" Error loading pipeline: {e}")
            exit(1)

        # MAKE PREDICTIONS
        logging.info("Start prediction...")
        try:
            predictions = loaded_rf_model.transform(df_final)

            predictions = predictions.withColumn(
                "prediction_probability",
                get_pred_prob(col("probability"))
            )
            logging.info("Predictions generated for DNS Tunnel Detection ")
            
            
            THRESHOLD = 50

            # Override prediction using threshold
            predictions = predictions.withColumn(
                "final_prediction",
                when(col("prediction_probability") >= THRESHOLD, 1).otherwise(0)
            )
            
        except Exception as e:
            logging.info(f" Error computing prediction {e}")
            exit(1)

        # Filter  malicious sessions
        malicious_sessions = predictions.filter(predictions.final_prediction == 1)
        non_malicious_sessions = predictions.filter(predictions.final_prediction == 0)

        # Build alert payload
        output_df1 = non_malicious_sessions.select(
            struct(
                struct(
                    col("session_id").alias("id"),
                ).alias("session"),
                struct(
                    col("dns_domain_name").alias("dns_domain_name"),
                    col("domain_entropy").alias("trigram_entropy")
                ).alias("payload"),

            ).alias("match_body"),
            (col("prediction_probability")).alias("score")
        )

        # Convert Spark → Pandas
        df_non = output_df1.toPandas()

        csv_path = "/home/sudipta/DNN_SERVICE/DNS_non_malicious.csv"

        if not os.path.exists(csv_path):
            df_non.to_csv(csv_path, index=False)
            logging.info(f" Created new CSV with {len(df_non)} sessions: {csv_path}")
        else:
            existing_df = pd.read_csv(csv_path)
            combined_df = pd.concat([existing_df, df_non], ignore_index=True)
            combined_df.to_csv(csv_path, index=False)
            logging.info(
                f" Appended {len(df_non)} new sessions. Total: {len(combined_df)}"
            )

        # Empty check
        if malicious_sessions.rdd.isEmpty():
            logging.info(" No malicious sessions detected, skipping alert generation...")
        else:
            count_before = malicious_sessions.count()
            logging.info(f" Found {count_before} malicious sessions before alert supression logic")

            
            alert_supression_logic(malicious_sessions)


            # Build alert payload
            output_df2 = malicious_sessions.select(
                struct(
                    struct(
                        col("session_id").alias("id"),
                        
                    ).alias("session"),
                    struct(
                        col("dns_domain_name").alias("dns_domain_name"),
                        col("domain_entropy").alias("trigram_entropy")
                        
                    ).alias("payload"),

                ).alias("match_body"),
                (col("prediction_probability")).alias("score")
            )

            # Convert Spark → Pandas
            df_csv = output_df2.toPandas()

            csv_path = "/home/sudipta/DNN_SERVICE/DNS_malicious.csv"

            if not os.path.exists(csv_path):
                df_csv.to_csv(csv_path, index=False)
                logging.info(f" Created new CSV with {len(df_csv)} sessions: {csv_path}")
            else:
                existing_df = pd.read_csv(csv_path)
                combined_df = pd.concat([existing_df, df_csv], ignore_index=True)
                combined_df.to_csv(csv_path, index=False)
                logging.info(
                    f" Appended {len(df_csv)} new sessions. Total: {len(combined_df)}"
                )

#shutdown spark
def shutdown_spark_session(spark):
    if spark:
        spark.stop() 
    logging.info("spark session shutdown...")    


def process_dns_tunnel_data(dns_tunnel_data):

    logging.info(f" DNS Tunnel Detection started...")
    if dns_tunnel_data is None or dns_tunnel_data.empty:
        logging.warning("DNS tunnel data is empty. Skipping.")
        return
    dns_tunnel_data = dns_tunnel_data[["dns_domain_names", "session_id", "src_ip","start_time_str"]]
    spark = None
    spark = create_spark_session(spark)
    
    df = spark.createDataFrame(dns_tunnel_data)

    # clean dns name
    df_clean = clean_data(df, spark)

    # create importent feature
    df_dns = create_features(df_clean,spark)

    # transform features
    df_final = transform_features(df_dns,spark)
    df_final = df_final.cache()

    #prediction_pipeline
    make_dns_tunnel_prediction(df_final,spark)

    shutdown_spark_session(spark)

        



def process_tunnel_data(data, CONFIG_LOADER, DNNUTIL):
    # make configure loader and dnnutils as global in this script
    global config_loader_object, dnnutil_object
    config_loader_object = CONFIG_LOADER
    dnnutil_object = DNNUTIL
    #logging.info("Columns: %s", list(data.columns))
    '''
    # logging.info("Columns: %s", list(data.columns))
    # Columns: ['session_id', 'client_entropy', 'server_entropy', 'protocol', 'dpi_protocol', 'start_time_str', 'ip_protocol', 'dst_ip', 'src_ip', 'src_port', 'dst_port',
    #  'index_name', 'file_name', 'dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'dst_host', 'src_host', 'sttl', 'dttl', 'sload', 'dload', 'sinpkt', 'dinpkt', 'sjit', 'djit',
    # 'swin', 'stcpb', 'dtcpb', 'dwin', 'proto_3pc', 'proto_a/n', 'proto_aes-sp3-d', 'proto_any', 'proto_argus', 'proto_aris', 'proto_arp', 'proto_ax_25', 'proto_bbn-rcc',
    # 'proto_bna', 'proto_br-sat-mon', 'proto_cbt', 'proto_cftp', 'proto_chaos', 'proto_compaq-peer', 'proto_cphb', 'proto_cpnx', 'proto_crtp', 'proto_crudp', 'proto_dcn',
    # 'proto_ddp', 'proto_ddx', 'proto_dgp', 'proto_egp', 'proto_eigrp', 'proto_emcon', 'proto_encap', 'proto_esp', 'proto_etherip', 'proto_fc', 'proto_fire', 'proto_ggp',
    # 'proto_gmtp', 'proto_gre', 'proto_hmp', 'proto_i-nlsp', 'proto_iatp', 'proto_ib', 'proto_icmp', 'proto_idpr', 'proto_idpr-cmtp', 'proto_idrp', 'proto_ifmp', 'proto_igmp',
    # 'proto_igp', 'proto_il', 'proto_ip', 'proto_ipcomp', 'proto_ipcv', 'proto_ipip', 'proto_iplt', 'proto_ipnip', 'proto_ippc', 'proto_ipv6', 'proto_ipv6-frag', 'proto_ipv6-no',
    #  'proto_ipv6-opts', 'proto_ipv6-route', 'proto_ipx-n-ip', 'proto_irtp', 'proto_isis', 'proto_iso-ip', 'proto_iso-tp4', 'proto_kryptolan', 'proto_l2tp', 'proto_larp',
    # 'proto_leaf-1', 'proto_leaf-2', 'proto_merit-inp', 'proto_mfe-nsp', 'proto_mhrp', 'proto_micp', 'proto_mobile', 'proto_mtp', 'proto_mux', 'proto_narp', 'proto_netblt',
    # 'proto_nsfnet-igp', 'proto_nvp', 'proto_ospf', 'proto_pgm', 'proto_pim', 'proto_pipe', 'proto_pnni', 'proto_pri-enc', 'proto_prm', 'proto_ptp', 'proto_pup', 'proto_pvp',
    # 'proto_qnx', 'proto_rdp', 'proto_rsvp', 'proto_rtp', 'proto_rvd', 'proto_sat-expak', 'proto_sat-mon', 'proto_sccopmce', 'proto_scps', 'proto_sctp', 'proto_sdrp',
    # 'proto_secure-vmtp', 'proto_sep', 'proto_skip', 'proto_sm', 'proto_smp', 'proto_snp', 'proto_sprite-rpc', 'proto_sps', 'proto_srp', 'proto_st2', 'proto_stp', 'proto_sun-nd',
    #  'proto_swipe', 'proto_tcf', 'proto_tcp', 'proto_tlsp', 'proto_tp++', 'proto_trunk-1', 'proto_trunk-2', 'proto_ttp', 'proto_udp', 'proto_udt', 'proto_unas', 'proto_uti',
    # 'proto_vines', 'proto_visa', 'proto_vmtp', 'proto_vrrp', 'proto_wb-expak', 'proto_wb-mon', 'proto_wsn', 'proto_xnet', 'proto_xns-idp', 'proto_xtp', 'proto_zero',
    # 'state_acc', 'state_clo', 'state_con', 'state_eco', 'state_ecr', 'state_fin', 'state_int', 'state_ito', 'state_mas', 'state_no', 'state_par', 'state_req', 'state_rst',
    # 'state_tst', 'state_txd', 'state_urh', 'state_urn', 'service_3l-l1', 'service_agps-port', 'service_amp', 'service_arcp', 'service_bcs-lmserver', 'service_blackjack',
    # 'service_bluectrlproxy', 'service_blwnkl-port', 'service_cadkey-tablet', 'service_canocentral0', 'service_cft-1', 'service_cgn-stat', 'service_ctdhercules', 'service_dbm',
    # 'service_dhcp', 'service_dhcpv6-client', 'service_dicom-tls', 'service_distcc', 'service_dns', 'service_drmsfsd', 'service_drp', 'service_dsom-server',
    #  'service_dvl-activemail', 'service_easy-soft-mux', 'service_efi-lm', 'service_elad', 'service_eoss', 'service_epmap', 'service_eppc', 'service_equationbuilder',
    # 'service_ets', 'service_fazzt-ptp', 'service_fc-ser', 'service_fiveacross', 'service_ftp', 'service_ftp-data', 'service_fujitsu-neat', 'service_global-wlink',
    # 'service_gridgen-elmd', 'service_haipe-discover', 'service_here-lm', 'service_http', 'service_https', 'service_ias-reg', 'service_interpathpanel', 'service_irc',
    # 'service_kerberos', 'service_kfxaclicensing', 'service_krb524', 'service_ldap', 'service_lontalk-urgnt', 'service_lotusnote', 'service_madge-ltd', 'service_mctp',
    # 'service_mentaclient', 'service_metricadbc', 'service_microsoft-ds', 'service_mpfoncl', 'service_mpnjsocl', 'service_ms-olap3', 'service_ms-wbt-server', 'service_netbios',
    # 'service_netbios-dgm', 'service_netbios-ns', 'service_netbios-ssn', 'service_netcelera', 'service_neteh', 'service_netplan', 'service_nexstorindltd',
    # 'service_novell-lu6-2', 'service_ntp', 'service_odi-port', 'service_orion-rmi-reg', 'service_plato', 'service_pop3', 'service_qsoft', 'service_radius',
    # 'service_rfb', 'service_rmiregistry', 'service_router', 'service_rtp', 'service_rtsp', 'service_rwhois', 'service_scte104', 'service_sdp-portmapper',
    # 'service_sentinelsrm', 'service_smile', 'service_sms-rcinfo', 'service_smtp', 'service_snaresecure', 'service_snmp', 'service_ssdp', 'service_ssh', 'service_ssl',
    # 'service_sunrpc', 'service_tht-treasure', 'service_tls', 'service_toruxserver', 'service_ttnrepository', 'service_tunstall-pnc', 'service_ucentric-ds',
    # 'service_unihub-server', 'service_unisql', 'service_unknown', 'service_utime', 'service_vnc-server', 'service_vpvd', 'service_wanscaler', 'service_warmspotmgmt',
    #  'service_windb', 'service_winjaserver', 'service_wusage', 'service_xinupageserver', 'dns_name', 'Total_Fwd_Packets', 'Total_Backward_Packets',
    # 'Bwd_Packets_Length_Total', 'Bwd_Packet_Length_Max', 'Fwd_IAT_Mean', 'client_pkt_cnt', 'server_pkt_cnt', 'client_total_payload_size', 'Flow_Duration',
    # 'backward_vs_forward', 'Bwd_Packet_Length_Mean', 'Flow_Bytes_per_s', 'Flow_IAT_Std', 'Bwd_Packets_per_s', 'Packet_Length_Mean', 'mu_c', 'mu_s', 'mu', 'Down_Up_Ratio',
    # 'Avg_Bwd_Segment_Size', 'Packet_Length_Variance', 'Fwd_Pkt_Len_Max', 'TotLen_Fwd_Pkts', 'TotLen_Bwd_Pkts', 'Tot_Bwd_Pkts', 'Fwd_IAT_Std', 'Bwd_IAT_Std', 'Fwd_Pkt_Len_mean',
    # 'Flow_Packets/s', 'Flow_IAT_Mean', 'FIN_Flag_Cnt', 'session_total_bytes', 'packet_count','dns_domain_names', 'term_clause', 'src_mac', 'client_tcp_flags', 'server_tcp_flags',
    #  'ssl_version', 'tls_client_fingerprint']
    '''
    
    # add here logic for dns
    dns_tunnel_data = data[data[str_protocol] == "dns"]
    if config_loader_object.is_dns_tunnel_enabled == 1:
        process_dns_tunnel_data(dns_tunnel_data)

    # add here logic for http
    http_tunnel_data = data[data[str_protocol] == "http"]
    if config_loader_object.is_http_tunnel_enabled == 1:
        process_http_tunnel_data(http_tunnel_data)

    # add here logic for https
    https_tunnel_data = data[data[str_protocol].isin(["https", "tls"])]
    if config_loader_object.is_https_tunnel_enabled == 1:
        process_https_tunnel_data(https_tunnel_data)
