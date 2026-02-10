//Author: Nilesh Sengupta
package com.vehere.ndr.dnn.session

import org.apache.spark.sql.{SparkSession, Row}
import java.io.PrintWriter
import org.apache.spark.sql.functions._
import scala.collection.mutable
import org.apache.spark.sql.types._
import org.apache.spark.sql.types.LongType
import scala.collection.immutable.ListMap
import scala.collection.mutable
import org.apache.spark.sql.DataFrame
import scala.io.Source
import org.apache.spark.sql.functions._
import org.apache.spark.sql.AnalysisException
import scala.reflect.io.Directory
import java.io.File
import java.util.concurrent.Executors
import java.text.SimpleDateFormat
import java.util.Calendar
import java.io._
import ujson._

object ConfigLoader {
  val parquetDirectory = "/usr/local/bin/mldnn/preproc_dnn_input"
  val mappingPath = "/usr/local/bin/mldnn/ml_dnn_parser/mapping.csv"
  val outputParquetPath = "/usr/local/bin/mldnn/dnn_input"

  // Load partitionNum from JSON using ujson
  val configJsonPath = "/usr/local/etc/dictionaries/dnn/config.json"
  val partitionNum: Int = {
    val source = Source.fromFile(configJsonPath)
    val jsonString = try source.mkString finally source.close()
    val json = ujson.read(jsonString)
    json("PRE_PROCESSOR_OUTPUT_PARTITIONS").num.toInt
  }

  // Schema using which the raw parquet file is read
  val schema: StructType = StructType(Seq(
    StructField("session", StructType(Seq(
      StructField("id", StringType, nullable = true),
      StructField("dpi_protocol", StringType, nullable = true),
      StructField("start_time_str", StringType, nullable = true),
      StructField("index_name", StringType, nullable = true),
      StructField("server_entropy", LongType, nullable = true),
      StructField("client_entropy", LongType, nullable = true),
      StructField("end_time", LongType, nullable = true),
      StructField("start_time", LongType, nullable = true),
      StructField("received_packets", LongType, nullable = true),
      StructField("transmitted_packets", LongType, nullable = true),
      StructField("received_bytes", LongType, nullable = true),
      StructField("transmitted_bytes", LongType, nullable = true),
      StructField("client_average_interarrival_time", LongType, nullable = true),
      StructField("server_average_interarrival_time", LongType, nullable = true),
      StructField("client_std_dev_interarrival_time", LongType, nullable = true),
      StructField("server_std_dev_interarrival_time", LongType, nullable = true),
      StructField("client_max_pkt_size", LongType, nullable = true),
      StructField("client_total_payload_size", LongType, nullable = true),
      StructField("server_total_payload_size", LongType, nullable = true),
      StructField("server_max_pkt_size", LongType, nullable = true),
      StructField("protocol", StringType, nullable = true),
      StructField("term_clause", StringType, nullable = true),
      StructField("src_iface", StringType, nullable = true),
      StructField("input_file_name", StringType, nullable = true),
      StructField("client_nonempty_packet_count", LongType, nullable = true),
      StructField("server_nonempty_packet_count", LongType, nullable = true),
      StructField("client_tcp_initial_flags", StringType, nullable = true),
      StructField("server_tcp_initial_flags", StringType, nullable = true)
      

    )), nullable = true),
    StructField("transport", StructType(Seq(
      StructField("protocol", StringType, nullable = true),
      StructField("src_port", LongType, nullable = true),
      StructField("dst_port", LongType, nullable = true),
      StructField("src_flags", StringType, nullable = true),
      StructField("dst_flags", StringType, nullable = true)
    )), nullable = true),
    StructField("network", StructType(Seq(
      StructField("ip_protocol", StringType, nullable = true),
      StructField("dst_ip", StringType, nullable = true),
      StructField("src_ip", StringType, nullable = true),
      StructField("src_ttl", LongType, nullable = true),
      StructField("dst_ttl", LongType, nullable = true),
      StructField("dst_host", StringType, nullable = true),
      StructField("src_host", StringType, nullable = true)
    )), nullable = true),
    StructField("datalink", StructType(Seq(
      StructField("src_eth", StringType, nullable = true)

    )), nullable = true),
    StructField("payload", StructType(Seq(
      StructField("dns_domain_names", ArrayType(StringType, containsNull = true), nullable = true),
      StructField("ssl_version", StringType, nullable = true),
      StructField("tls_client_fingerprint", StringType, nullable = true),
    )), nullable = true)
  ))

  val durFieldName = "dur"
  val sessionEndTime = "session.end_time"
  val sessionStartTime = "session.start_time"
  val sessionTransmittedBytes = "session.transmitted_bytes"
  val sessionReceivedBytes = "session.received_bytes"
  
  //HTTP TUNNEL
  val start_time="session.start_time"
  val end_time="session.end_time"
  val transmitted_bytes = "session.transmitted_bytes"
  val received_bytes = "session.received_bytes"
  val Total_Fwd_Packets="session.transmitted_packets"
  val Total_Backward_Packets="session.received_packets"
  val Fwd_Packets_Length_Total="session.transmitted_bytes"
  val Bwd_Packets_Length_Total="session.received_bytes"
  val Bwd_Packet_Length_Max="session.server_max_pkt_size"
  val Fwd_IAT_Mean="session.client_average_interarrival_time"
  val Fwd_IAT_Std="session.client_std_dev_interarrival_time"
  val Bwd_IAT_Std="session.server_std_dev_interarrival_time"
  val client_pkt_cnt="session.client_nonempty_packet_count"
  val server_pkt_cnt="session.server_nonempty_packet_count"
  val client_total_payload_size="session.client_total_payload_size"
  val server_total_payload_size="session.server_total_payload_size"


//https tunnel
  val Fwd_Pkt_Len_Max="session.client_max_pkt_size"
  val TotLen_Fwd_Pkts="session.transmitted_bytes"
  val TotLen_Bwd_Pkts="session.received_bytes"
  val Tot_Bwd_Pkts="session.received_packets" 
  val src_flags="transport.src_flags"
  val dst_flags="transport.dst_flags"

  




  val payloadDNSDomainNames = "payload.dns_domain_names"
  val transportProtocol = "transport.protocol"
  val sessionProtocol = "session.protocol"
  val sessionTermClause = "session.term_clause"
  //TO BE CHANGED ACCORDING TO BUILD >1.3 SHOULD HAVE session.input_filename
  val sessionInputFileName = "session.input_file_name"

  // CSV field names
  val sloadFieldName = "sload"
  val dloadFieldName = "dload"
  val dnsNameFieldName = "dns_name"
  val protoPrefix = "proto_"
  val servicePrefix = "service_"
  val statePrefix = "state_"


  // Default DNS value
  val defaultDNS = ""

  // Output file path
  val outputFilePathiface = "/usr/local/bin/mldnn/iface_values.txt"

  // File extension
  val pcapFileExtension = ".pcap"

  val strSession = "session"
  val strNetwork = "network"
  val strTransport = "transport"
  val strNetworkIpProtocol = "network.ip_protocol"
  val strNetworkProtocolDccp = "dccp"
  val strNetworkProtocolSctp = "sctp"
  val strNetworkProtocoltcp = "tcp"
  val strNetworkProtocoludp = "udp"
  val strSessionProtocol = "session.protocol"
  val strSessionProtocolbootps = "bootps"
  val strSessionProtocoldhcp = "dhcp"
  val strSessionProtocoligmp = "igmp"
  val strSessionProtocoldns = "dns"
  val strServerNonEmptyPktcnt = "server_nonempty_packet_count"
  val strClientNonemptyPacketCount = "client_nonempty_packet_count"
  val strSrcIP = "src_ip"
  val strDstIp = "dst_ip"
}
