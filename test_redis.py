from pyspark.sql import SparkSession
from pyspark.sql.types import *
from pyspark.sql import Row

spark = SparkSession.builder.getOrCreate()

schema = StructType([
    StructField("src_ip", StringType(), True),
    StructField("dns_domain_name", StringType(), True),
    StructField("start_time_str", StringType(), True),
    StructField("domain_entropy", DoubleType(), True)
])

data = [
    Row(
        src_ip="10.10.10.5",
        dns_domain_name="xk92kslq9d0a.example.com",
        start_time_str="2026-01-29 17:34:28.964",
        domain_entropy=4.72
    ),
    Row(
        src_ip="10.10.10.5",
        dns_domain_name="9as8d7f6g5h.example.com",
        start_time_str="2026-01-29 17:34:31.112",
        domain_entropy=4.85
    ),
    Row(
        src_ip="10.10.10.5",
        dns_domain_name="zzxq91mnbvcx.example.com",
        start_time_str="2026-01-29 17:34:37.601",
        domain_entropy=4.91
    ),
    Row(
        src_ip="10.10.10.5",
        dns_domain_name="0a9s8d7f6g5h.csdsfg.co",
        start_time_str="2026-01-29 17:34:54.601",
        domain_entropy=5.02
    ),
    Row(
        src_ip="10.10.10.2000",
        dns_domain_name="xk92kslq9d0a.bat.com",
        start_time_str="2026-01-29 17:34:28.964",
        domain_entropy=4.72
    ),
    Row(
        src_ip="10.10.10.2000",
        dns_domain_name="9as8d7f6g5h.csdsfg.co",
        start_time_str="2026-01-29 17:34:31.112",
        domain_entropy=4.85
    ),
    Row(
        src_ip="10.10.10.2000",
        dns_domain_name="zzxq91mnbvcx.csdsfg.co",
        start_time_str="2026-01-29 17:34:37.601",
        domain_entropy=4.91
    ),
    Row(
        src_ip="10.10.10.2000",
        dns_domain_name="0a9s8d7f6g5h.csdsfg.co",
        start_time_str="2026-01-29 17:34:54.601",
        domain_entropy=5.02
    )
]

malicious_sessions = spark.createDataFrame(data, schema)
malicious_sessions.show(truncate=False)


def alert_supression_logic(malicious_sessions):
    import redis
    import pandas as pd
    import time
    from pyspark.sql.functions import split, size, expr, concat_ws, col

    # ---------------- REDIS CONFIG ----------------
    REDIS_HOST = "10.1.3.219"
    REDIS_PORT = 7000
    REDIS_PASS = "admin"
    REDIS_DB = 10

    WINDOW_SEC =600   # 10 minutes

    r = redis.Redis(
        host=REDIS_HOST,
        port=REDIS_PORT,
        password=REDIS_PASS,
        db=REDIS_DB,
        decode_responses=True
    )

    
    df = malicious_sessions.select(
        "src_ip", "dns_domain_name"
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

    df = df.withColumn(
        "subdomain",
        concat_ws(
            ".",
            expr("slice(labels, 1, size(labels)-2)")
        )
    )

    df = df.select(
        "src_ip", "sld", "subdomain"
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

    print("[REDIS] Completed dump for alert suppression")



alert_supression_logic(malicious_sessions)