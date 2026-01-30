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
import com.vehere.ndr.dnn.session.ConfigLoader._
import org.apache.hadoop.fs.FileSystem
import org.apache.hadoop.fs.Path
object SessionPreProcessor {

  object ConfigLoader {
    def loadConfig(path: String): Map[String, String] = {
      val source = Source.fromFile(path)
      val lines = source.getLines().toList
      source.close()
      lines.map { line =>
        val Array(key, value) = line.split('=')
        key.trim -> value.trim
      }.toMap
    }
  }

  def logError(errorMsg: String, logFilePath: String): Unit = {
  val writer = new PrintWriter(new File(logFilePath))
  writer.println(errorMsg)
  writer.close()
 }

  def writeMapToCSV(map: mutable.Map[String, Array[Any]], filePath: String): Unit = {
    val writer = new PrintWriter(filePath)
    try {
      writer.println(map.keys.mkString(","))
      for (values <- map.values.transpose) {
        writer.println(values.mkString(","))
      }
    } finally {
      writer.close()
    }
  }
//Check if a column exists in a DF or not
def doesColumnExist(df: DataFrame, columnName: String): Boolean = {
    def checkColumn(colNames: Array[String], colName: String): Boolean = {
        colNames.exists { name =>
            if (name == colName) {
                true
            } else if (name.contains(".")) {
                val Array(parent, child) = name.split("\\.", 2)
                print(parent)
                print(child)
                parent == colName || checkColumn(Array(child), colName)
            } else {
                false
            }
        }
    }
    
    checkColumn(df.columns, columnName)
}
//To typecast values, everything is not kept as double to reduce size of resultant file
  def convertValue(value: Any, dataType: String): Any = {
    dataType match {
      case "Int" => value.toString.toDouble.toInt
      case "Double" => value.toString.toDouble
      case "String" => value.toString
      case _ => value
    }
  }
//To Initialize Spark Session
  def initializeSparkSession(): SparkSession = {
    SparkSession.builder()
      .appName("App")
      .config("spark.master", "local[*]")
      .config("spark.log.level", "WARN")
      .getOrCreate()
  }

//In the mapping.csv it is csvfield i.e the name of the field for DNN predictor, jsonField i.e the field location in Probe JSON and timestamp
//This function takes the raw DF and maps the data to the csvField, also derives some features
def processColumn(resultDF: DataFrame, mappingPath: String, spark: SparkSession): DataFrame = {
    val mappingDF = spark.read.option("header", "false").csv(mappingPath)
    var updatedDF = resultDF

    mappingDF.collect().foreach { row =>
      val jsonField = row.getString(1).trim
      val csvField = row.getString(0).trim
      val dataType = row.getString(2).trim
      

      updatedDF = csvField match {
        //Probe duration is low resolution, hence it is derived
        case "dur" =>
          try {
            updatedDF.withColumn(csvField,
              when(lit(jsonField) === lit(1),
                ((col(sessionEndTime: String) - col(sessionStartTime: String)) / 1000) //in sec 
                  .cast(dataType)).otherwise(lit(0)))
          } catch {
            case _: AnalysisException =>
              updatedDF.withColumn(csvField,
                when(lit(jsonField) === lit("1"),
                  ((col(sessionEndTime: String) - col(sessionStartTime: String)) / 1000)
                    .cast(dataType)).otherwise(lit(0)))
          }
        //sload and dload are derived as transmitted/received bytes * 8 / dur
        //Represents bit per sec
        case "sload" =>
          try {
            updatedDF.withColumn(csvField,
              when(lit(jsonField) === lit(2),
                ((col(sessionTransmittedBytes: String) * 8) / (col(sessionEndTime: String) - col(sessionStartTime: String)))
                  .cast(dataType)).otherwise(lit(0)))
          } catch {
            case _: AnalysisException =>
              updatedDF.withColumn(csvField, lit(0))
          }

        case "dload" =>
          try {
            updatedDF.withColumn(csvField,
              when(lit(jsonField) === lit(3),
                ((col(sessionReceivedBytes) * 8) / (col(sessionEndTime) - col(sessionStartTime)))
                  .cast(dataType)).otherwise(lit(0)))
          } catch {
            case _: AnalysisException =>
              updatedDF.withColumn(csvField, lit(0))
          }
        case "dns_name" =>
          try {
            updatedDF.withColumn(csvField,
              when(lit(jsonField) === lit(7),
                col(payloadDNSDomainNames).getItem(0)
              )
            )
          } catch {
            case _: AnalysisException =>
              updatedDF.withColumn(csvField, lit(defaultDNS).cast(dataType))
          }

        //HTTP


        case "Flow_Duration" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField.toInt) === lit(8) ,
              (
                col(end_time).cast("double") -
                col(start_time).cast("double")
              )

            ).otherwise(lit(0.0))
              .cast(dataType)
          )




        case "backward_vs_forward" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField.toInt) === lit(8) && col(Total_Fwd_Packets) > 0,
              (col(Total_Backward_Packets).cast("double") /
                col(Total_Fwd_Packets).cast("double")
              )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )
  
        case "Bwd_Packet_Length_Mean" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField.toInt) === lit(8) && col(Total_Backward_Packets) > 0,
              (col(received_bytes).cast("double") /
                col(Total_Backward_Packets).cast("double")
              )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )

        case "Flow_Bytes_per_s" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField.toInt) === lit(8) && (col(end_time).cast("double") - col(start_time).cast("double"))/1000 > 0,
              (  (
                col(transmitted_bytes).cast("double") + col(received_bytes).cast("double")
                ) /(
                  (col(end_time).cast("double") - col(start_time).cast("double"))/1000      
                )
                          
              )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )

        case "Flow_IAT_Std" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField.toInt) === lit(8) && (col(Total_Fwd_Packets) + col(Total_Backward_Packets)) >0 ,
              (
                (
                    (col(Total_Fwd_Packets).cast("double") * col(Fwd_IAT_Std).cast("double")) +
                    (col(Total_Backward_Packets).cast("double") * col(Bwd_IAT_Std).cast("double"))
                ) / (
                  col(Total_Fwd_Packets).cast("double") +
                    col(Total_Backward_Packets).cast("double")
                )
              )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )  

        case "Bwd_Packets_per_s" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField.toInt) === lit(8) && (col(end_time).cast("double") - col(start_time).cast("double"))/1000 > 0,
              (
              col(Total_Backward_Packets).cast("double") /(
                  (col(end_time).cast("double") - col(start_time).cast("double"))/1000
              )
                
              )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )  

        case "Packet_Length_Mean" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField.toInt) === lit(8) && (col(Total_Fwd_Packets).cast("double") + col(Total_Backward_Packets).cast("double")) > 0,
              ((
                col(transmitted_bytes).cast("double") +
                col(received_bytes).cast("double")
              ) /
                (
                col(Total_Fwd_Packets).cast("double") +
                col(Total_Backward_Packets).cast("double")
                )
              )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )  

        case "mu_c" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField.toInt) === lit(8) && col(client_pkt_cnt) > 0,
              (col(client_total_payload_size).cast("double") /
                col(client_pkt_cnt).cast("double")
              )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )  


        case "mu_s" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField.toInt) === lit(8) && col(server_pkt_cnt) > 0,
              col(server_total_payload_size).cast("double") /
                col(server_pkt_cnt).cast("double")
            ).otherwise(lit(0.0))
              .cast(dataType)
          )

        case "mu" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField.toInt) === lit(8) && (col(client_pkt_cnt) +col(server_pkt_cnt)) > 0,
               (
                  (
                      (col(client_total_payload_size).cast("double") + col(server_total_payload_size).cast("double")) 
                  ) / (
                      (col(client_pkt_cnt).cast("double") + col(server_pkt_cnt).cast("double")) 
                  )
               )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )


        case "Down_Up_Ratio" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField) === lit(8) && col(Total_Fwd_Packets) > 0,
              (col(Total_Backward_Packets).cast("double") /
                col(Total_Fwd_Packets).cast("double")
              )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )


        case "Avg_Bwd_Segment_Size" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField) === lit(8) && col(server_pkt_cnt) > 0,
              (col(server_total_payload_size).cast("double") /
                col(server_pkt_cnt).cast("double")
              )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )




        case "Fwd_Pkt_Len_mean" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField) === lit(9) && col(client_pkt_cnt) > 0,
              (col(client_total_payload_size).cast("double") /
                col(client_pkt_cnt).cast("double")
              )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )

        case "Flow_Packets/s" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField) === lit(9) && ((col(end_time).cast("double") - col(start_time).cast("double"))/1000.0) > 0,
              ((
                col(Total_Fwd_Packets).cast("double") +
                col(Total_Backward_Packets).cast("double")
                ) /(
                   (col(end_time).cast("double") - col(start_time).cast("double"))/1000.0
                )
                
              )
            ).otherwise(lit(0.0))
              .cast(dataType)
          )          


        case "Flow_IAT_Mean" =>
          val totalPkts =
            col(Total_Fwd_Packets).cast("double") +
            col(Total_Backward_Packets).cast("double")

          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField) === lit(9) &&
              totalPkts > 1 &&
              (col(end_time) - col(start_time)) > 0,

              (col(end_time).cast("double") - col(start_time).cast("double")) /
              (totalPkts - lit(1.0))
            ).otherwise(lit(0.0))
            .cast(dataType)
          )


        case "FIN_Flag_Cnt" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField) === lit(9),
              (
                when(col(src_flags).isNotNull && col(src_flags).contains("F"), 1).otherwise(0) +
                when(col(dst_flags).isNotNull && col(dst_flags).contains("F"), 1).otherwise(0)
              )
            ).otherwise(lit(0))
            .cast(dataType)
          )

        case "session_total_bytes" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField) === lit(9),   
              col(TotLen_Fwd_Pkts).cast("double") +
              col(TotLen_Bwd_Pkts).cast("double")
            )
            .otherwise(lit(0.0))
            .cast(dataType)
          )

        case "packet_count" =>
          updatedDF.withColumn(
            csvField,
            when(
              lit(jsonField) === lit(9),   
              col(Total_Fwd_Packets).cast("double") +
              col(Total_Backward_Packets).cast("double")
            )
            .otherwise(lit(0.0))
            .cast(dataType)
          )

        //dns-tunnel
        case "dns_domain_names" =>
          try {
            updatedDF.withColumn(csvField,
              when(lit(jsonField) === lit(10),
                col(payloadDNSDomainNames)
              ).otherwise(array(lit(defaultDNS)))
            )
          } catch {
            case _: AnalysisException =>
              updatedDF.withColumn(csvField, array(lit(defaultDNS)))
          }





        //Encode protocol, service and state in one-Hot encoding for DNN
        case _ if csvField.startsWith(protoPrefix: String) =>
          val protocolName = csvField.stripPrefix(protoPrefix: String)
          updatedDF.withColumn(csvField,
            when(lower(trim(col(transportProtocol))) === lower(lit(protocolName)), 1)
              .otherwise(lit(0))
              .cast(dataType))

        case _ if csvField.startsWith(servicePrefix) =>
          val serviceName = csvField.stripPrefix(servicePrefix: String)
          updatedDF.withColumn(csvField,
            when(lower(trim(col(sessionProtocol))) === lower(lit(serviceName: String)), 1)
              .otherwise(lit(0))
              .cast(dataType))

        case _ if csvField.startsWith(statePrefix) =>
          val stateName = csvField.stripPrefix(statePrefix: String)
          updatedDF.withColumn(csvField,
            when(lower(trim(col(sessionTermClause))) === lower(lit(stateName: String)), 1)
              .otherwise(lit(0))
              .cast(dataType))
        //Case for non exceptional fields for which direct mapping is possible
        case _ =>
          try {
            updatedDF.withColumn(csvField,
              when(col(jsonField).isNotNull, col(jsonField)).otherwise(lit(0))
                .cast(dataType))
          } catch {
            case _: AnalysisException =>
              updatedDF.withColumn(csvField, lit(0).cast(dataType))
          }
      }
    }
    //Write name of interface in a file, useful for debugging when a pcap was received / received at all by DNN
    val filteredSrcIface = updatedDF.filter(col(sessionInputFileName).contains(pcapFileExtension))
    val srcIface = filteredSrcIface.select(sessionInputFileName).collect().mkString("\n")

    val dateFormat = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss")
    val currentTime = dateFormat.format(Calendar.getInstance().getTime())
    val writer = new PrintWriter(new BufferedWriter(new FileWriter(outputFilePathiface, true)))
    writer.append(s"$currentTime: $srcIface\n")
    writer.close()

    updatedDF
  }

def getColumnNamesFromMapping(mappingPath: String, spark: SparkSession): Seq[String] = {
    val mappingDF = spark.read.option("header", "false").csv(mappingPath)
    mappingDF.select("_c0").collect().map(_.getString(0))
  }



def getListOfFiles(directory: String): Array[String] = {
  new File(directory).listFiles.filter(_.isFile).map(_.getAbsolutePath)
}

  def processFile(parquetFile: String, mappingPath: String): DataFrame = {
    println(f"Processing:$parquetFile")
    val spark = initializeSparkSession()
    val parquetFiles = spark.read.parquet(parquetFile).limit(1)
    processColumn(parquetFiles, mappingPath, spark)
  }


def deleteFilesInDirectory(directoryPath: String): Unit = {
  val directory = new File(directoryPath)
  val files = directory.listFiles()
  if (files != null) {
    for (file <- files) {
      if (file.isFile) {
        file.delete()
      }
    }
  }
}


   def main(args: Array[String]): Unit = {
    try{
      val spark = initializeSparkSession()
      val columnNames = getColumnNamesFromMapping(mappingPath, spark)
      var parquetFiles = spark.read.schema(schema).parquet(parquetDirectory)
      if(doesColumnExist(parquetFiles, strSession) && doesColumnExist(parquetFiles, strNetwork) && doesColumnExist(parquetFiles, strTransport)){
        //Filter invalid records and DNS records OUT
        parquetFiles = parquetFiles
        .filter(col(strNetwork)(strSrcIP) isNotNull)
        .filter(col(strNetwork)(strDstIp) isNotNull)
        //Partition Size can be tuned from config to enhance performace for specific profile
        val updatedDF = processColumn(parquetFiles, mappingPath, spark)
        val selectedColumnsDF = updatedDF.select(columnNames.head, columnNames.tail: _*)
        val dataHoardingDF = updatedDF.select("sbytes", "dbytes", "src_ip")
        dataHoardingDF.write.mode("append").option("header", "true").json("/usr/local/bin/mldnn/data_hoarding")
        val repartitionedDF = selectedColumnsDF.repartition((selectedColumnsDF.count() / partitionNum).toInt + 1)
        repartitionedDF.write.mode("append").option("header", "true").parquet(outputParquetPath)
        
      }
      spark.stop()
    }catch{
      case _: Throwable => println("Exception Occurred")
    }finally{
      val spark = initializeSparkSession()
      val hadoopConf = spark.sparkContext.hadoopConfiguration
      val hdfs = FileSystem.get(hadoopConf)
      val parquetFilesPath = new Path(parquetDirectory)
      val status = hdfs.listStatus(parquetFilesPath)
      status.foreach { fileStatus =>
        if (fileStatus.isFile && fileStatus.getPath.getName.endsWith(".parquet")) {
          hdfs.delete(fileStatus.getPath, true)
        }
      }
      spark.stop()
    }

  }
}