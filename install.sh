#!/bin/bash

cp /home/sudipta/DNN_SERVICE/tunnel_session_predictor.py /usr/local/bin/mldnn
cp /home/sudipta/DNN_SERVICE/session_predictor.py /usr/local/bin/mldnn
cp /home/sudipta/DNN_SERVICE/darknet_scan_predictor.py /usr/local/bin/mldnn
#cp /home/sudipta/DNN_SERVICE/Updated_Unique_Ips.csv /usr/local/bin/mldnn/darknet_scan
cp /home/sudipta/DNN_SERVICE/alert_supression.py /usr/local/bin/mldnn
#cp /home/sudipta/DNN_SERVICE/mldnn.sh /usr/local/bin/mldnn

cp /home/sudipta/DNN_SERVICE/dnn_configloader.py /usr/local/bin/mldnn
cp /home/sudipta/DNN_SERVICE/config.json /usr/local/etc/dictionaries/dnn


#cp -r /home/sudipta/DNN_SERVICE/dns_tunnel_models/* /usr/local/bin/mldnn/model
# mvn clean install && cd target && zip -d ml_dnn_parser-0.0.1.jar META-INF/*.RSA META-INF/*.DSA META-INF/*.SF && cp ml_dnn_parser-0.0.1.jar /usr/local/bin/mldnn/ml_dnn_parser/target/ && cd .. && cp mapping.csv /usr/local/bin/mldnn/ml_dnn_parser/ && systemctl stop mldnn && systemctl start mldnn && journalctl -fu mldnn

echo -e "updating service mldnn with tunnel activity...\n"


#chmod +x /usr/local/bin/mldnn/mldnn.sh
#sed -i 's/\r$//' /usr/local/bin/mldnn/mldnn.sh

systemctl daemon-reload
systemctl enable mldnn.service
systemctl stop mldnn.service
systemctl start mldnn.service
journalctl -fu mldnn