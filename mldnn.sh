#!/bin/bash
# Author: Nilesh Sengupta


#Configuration
TASKSET_PARSER_CONFIG_FILE="/usr/local/bin/mldnn/cpu.json"
LOG_FILE="/var/log/mlanalysis/mldnn.log"
DNN_PREPROCESSOR_INPUT="/usr/local/bin/mldnn/preproc_dnn_input"
DNN_RAW_INPUT="/var/log/vehere/dpi/dnn_input"
DNN_RAW_TRAFFIC_JAR="/usr/local/bin/mldnn/ml_dnn_parser/target/ml_dnn_parser-0.0.1.jar"
IFACE_VALUES_FILE="/usr/local/bin/mldnn/iface_values.txt"
SESSION_PREDICTOR_SCRIPT="/usr/local/bin/mldnn/session_predictor.py"
DNS_ALERTSUPRESSION_SCRIPT="/usr/local/bin/mldnn/alert_supression.py"
CONDA_SCRIPT_FILE="/root/miniconda3/etc/profile.d/conda.sh"
DBIP=$(sudo configure_server getbasicinfo database_master)
DBUI=$(sudo configure_server getbasicinfo database_u)
DBPW=$(sudo configure_server getbasicinfo database_p)

#Delete files older than 30 minutes from the folder provided in arg 1
delete_older_files() {
  if [ -d "$1" ]; then
    find "$1" -type f -mmin +30 -delete
  fi
}


#Setup miniconda3 to use appropriate environment
source $CONDA_SCRIPT_FILE
conda activate dnn

#Extract threads assigned for DNN from configure_server
prediction_cpus_core=$(jq -r '.prediction_cpus_probe | .[]' $TASKSET_PARSER_CONFIG_FILE)

for core in ${prediction_cpus_core[@]}; do
    prediction_cores+=",$core"
done

prediction_cores=${prediction_cores:1}


parser_cpus_core=$(jq -r '.parser_cpus_probe | .[]' $TASKSET_PARSER_CONFIG_FILE)

for core in ${parser_cpus_core[@]}; do
    parser_cores+=",$core"
done

parser_cores=${parser_cores:1}

#Create log files and iface_values files and give permissions
#iface_values file is used to track when a pcap was ingested into the DNN pipeline
touch $LOG_FILE
touch $IFACE_VALUES_FILE
chmod 744 $LOG_FILE
chmod 755 $IFACE_VALUES_FILE

#Set Max file descriptors to 5000 (not doing this throws OS Error for too many files open)
ulimit -n 5000

truncate -s 0 "$LOG_FILE"

#remove all files in temporary pre-processing directory
rm -f $DNN_PREPROCESSOR_INPUT/*

#Fire Python script for inference and alert generation in the background
taskset -c "$prediction_cores" python3 $SESSION_PREDICTOR_SCRIPT "$DBIP" "$DBUI" "$DBPW" & python3 $DNS_ALERTSUPRESSION_SCRIPT &



#Copy raw files and pre-process them for inference
first_time=1
while true; do
    echo "PARSING parquet files in dnn_input"
    delete_older_files "$DNN_PREPROCESSOR_INPUT"
    if [ "$first_time" -eq 0 ]; then
        if [ "$(ls -A "$DNN_RAW_INPUT")" ] && [ -z "$(ls -A "$DNN_PREPROCESSOR_INPUT")" ]; then
            mv "$DNN_RAW_INPUT"/*.parquet "$DNN_PREPROCESSOR_INPUT/"
            taskset -c "$parser_cores"  /usr/local/src/ml-analyzer-v3.2/bin/spark-submit $DNN_RAW_TRAFFIC_JAR
            rm -f $DNN_PREPROCESSOR_INPUT/*
        else
            echo "NO FILE IN DNN_INPUT"
        fi
    else
        if [ "$(ls -A "$DNN_RAW_INPUT")" ]; then
            mv "$DNN_RAW_INPUT"/*.parquet "$DNN_PREPROCESSOR_INPUT/"
            taskset -c "$parser_cores"  /usr/local/src/ml-analyzer-v3.2/bin/spark-submit $DNN_RAW_TRAFFIC_JAR
            rm -f $DNN_PREPROCESSOR_INPUT/*
        else
            echo "NO FILE IN DNN_INPUT"
        fi
        first_time=0
    fi
    sleep 2s
done
