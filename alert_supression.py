import redis
import os
import time
import pandas as pd
from datetime import datetime
import logging
import json
from dnn_configloader import config_loader
from dnn_constant_utils import *
from dnn_utils import dnnutil



'''
SETUP_FILE = "/usr/local/etc/setup_info.json"

def load_redis_config():
    with open(SETUP_FILE, "r") as f:
        cfg = json.load(f)

    return {
        "host": cfg["ml"]["dns"][0],
        "port": 7000,
        "password": cfg["ml"]["redis_pass"][0],
        "db": 10
    }

'''

if __name__ == "__main__":

    while True:
        try:

            config_loader_object = config_loader(str_session_data)
            config_loader_object.initialize_property()

            REDIS_HOST = config_loader_object.redis_ip
            REDIS_PORT = config_loader_object.redis_port
            REDIS_PASS = config_loader_object.redis_pass
            REDIS_DB = config_loader_object.redis_db


            SUBDOMAIN_THRESHOLD = 2
            OUTPUT_FILE = "/home/sudipta/DNN_SERVICE/final_alerts.csv"

            r = redis.Redis(
                host=REDIS_HOST,
                port=REDIS_PORT,
                password=REDIS_PASS,
                db=REDIS_DB,
                decode_responses=True
            )

            keys = r.keys("dns:subs:*")
            alerts = []

            for key in keys:
                count = r.scard(key)

                if count > SUBDOMAIN_THRESHOLD:
                    # dns:subs:<src_ip>:<sld>
                    _, _, src_ip, sld = key.split(":", 3)

                    subdomains = sorted(r.smembers(key))  

                    alerts.append({
                        #"alert_time": datetime.utcnow().isoformat(),
                        "src_ip": src_ip,
                        "sub_domains": ",".join(subdomains),
                        "sld": sld,
                        "subdomain_count": count
                    })

            if alerts:
                alert_df = pd.DataFrame(alerts)
                print(alert_df.to_string(index=False))

                if os.path.exists(OUTPUT_FILE):
                    existing_df = pd.read_csv(OUTPUT_FILE)
                    alert_df = pd.concat([existing_df, alert_df], ignore_index=True)

                    alert_df = alert_df.drop_duplicates(
                        subset=["src_ip", "sld", "sub_domains"]
                    )

                alert_df.to_csv(OUTPUT_FILE, index=False)
                #print(" Alert generated")

            time.sleep(60)

        except Exception as e:
            logging.error("DNS Alert suppression failed:", str(e))
            time.sleep(10)
