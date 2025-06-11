from typing import Any, Dict, List, Optional
import requests
import time
import datetime
from zoneinfo import ZoneInfo
import json
import logging
from dataclasses import dataclass
import traceback
import ipaddress
import shelve
import os
from dotenv import load_dotenv

load_dotenv()

blackip_key = os.environ.get("key")
print(blackip_key)

period = 2  # hours
store_period = 720  # hours
max_attack = 3
database = "/srv/hfish-blackip/db"
record_database = "/srv/hfish-blackip/record"
output_file = "/srv/hfish-blackip/ip.txt"

ustc_network_list = [
    ipaddress.ip_network("2001:DA8:D800::/48"),
    ipaddress.ip_network("2400:B600::/32"),
    ipaddress.ip_network("114.214.160.0/19"),
    ipaddress.ip_network("114.214.192.0/18"),
    ipaddress.ip_network("202.38.64.0/19"),
    ipaddress.ip_network("210.45.64.0/20"),
    ipaddress.ip_network("210.45.112.0/20"),
    ipaddress.ip_network("211.86.144.0/20"),
    ipaddress.ip_network("222.195.64.0/19"),
    ipaddress.ip_network("210.72.22.0/24"),
    ipaddress.ip_network("202.141.160.0/19"),
    ipaddress.ip_network("218.22.21.0/27"),
    ipaddress.ip_network("218.104.71.160/28"),
]


@dataclass
class BlackIP:
    ip: str
    location: str
    service_name: str
    service_port: int
    threat_level: str
    attack_info: str
    start_time: Optional[datetime.datetime]
    end_time: Optional[datetime.datetime]
    count: int = 0

    def __str__(self):
        return f"{self.ip} {self.location} [{self.threat_level}]{self.service_name}({self.service_port}) {self.start_time}-{self.end_time} ({self.count} times): {self.attack_info}"

    def __repr__(self):
        return self.__str__()

    def blackip_report(self) -> str:
        if self.service_port != 0:
            port = str(self.service_port).zfill(4)
        return f"{port} honeyport: {self.service_name} ({self.count} attacks)"


def fire(period: int = period) -> List[Dict[str, Any]]:
    end_ts = int(time.time())
    start_ts = end_ts - period * 3600

    payload = {
        "start_time": start_ts,
        "end_time": end_ts,
        "intranet": 0,
        "page_size": 10000,
        "page_no": 1,
        "service_name": [],
        "info_confirm": "1",
    }

    hfish_url = "https://202.38.64.194:4433/api/v1/attack/detail?api_key=qCFRQJOrFUFKdZkizWlcEJgbxyxZhVbooCMXpLLNbArQwwfbAeXHTVhLVSuEWLHS"
    logging.info("start querying hfish")
    resp = requests.post(hfish_url, json=payload, verify=False)

    content = json.loads(resp.text)
    response_code = content["response_code"]
    verbose_msg = content["verbose_msg"]
    assert response_code == 0, "response code error:" + verbose_msg

    total_num = int(content["data"]["total_num"])
    page_no = int(content["data"]["page_no"])
    page_size = int(content["data"]["page_size"])

    data = content["data"]["detail_list"]

    while page_no * page_size < total_num:
        payload["page_no"] = page_no + 1
        logging.info(f"getting {page_no+1} page [{page_no*page_size}/{total_num}]")

        resp = requests.post(hfish_url, json=payload, verify=False)
        content = json.loads(resp.text)
        response_code = content["response_code"]
        verbose_msg = content["verbose_msg"]
        if response_code != 0:
            logging.info(f"quit with response code: {response_code}: {verbose_msg}")
            break
        page_no = int(content["data"]["page_no"])
        page_size = int(content["data"]["page_size"])
        logging.info(f"finish {page_no} page [{page_no*page_size}/{total_num}]")
        data.extend(content["data"]["detail_list"])
    return data


def filter_rules(data: List[Dict[str, Any]]) -> Dict[str, BlackIP]:
    logging.info("start parsing data")
    result: Dict[str, BlackIP] = {}
    for item in data:
        try:
            service_name = item["service_name"]
            service_port = item.get("service_port", "0")
            service_port = int(service_port)
            attack_ip = item["attack_ip"]
            ip_location = item["ip_location"]
            threat_level = item.get("threat_level", "")
            attack_info: str = item.get("attack_info", "")
            attack_info = " ".join(attack_info.split())
            create_time = item["create_time"]
            item_time = datetime.datetime.fromtimestamp(
                float(create_time), ZoneInfo("Asia/Shanghai")
            )

            if service_name == "TCP端口监听" and service_port == 445:
                continue

            match = False
            for net in ustc_network_list:
                if ipaddress.ip_address(attack_ip) in net:
                    match = True
                    break
            if match:
                continue

            if attack_ip in result:
                result[attack_ip].location = ip_location
                result[attack_ip].service_name = service_name
                result[attack_ip].service_port = service_port
                if (
                    result[attack_ip].threat_level == "other"
                    or result[attack_ip].threat_level == ""
                ):
                    result[attack_ip].threat_level = threat_level
                if len(attack_info) > len(result[attack_ip].attack_info):
                    result[attack_ip].attack_info = attack_info
                result[attack_ip].count += 1
                if (
                    result[attack_ip].start_time is None
                    or item_time < result[attack_ip].start_time
                ):
                    result[attack_ip].start_time = item_time
                if (
                    result[attack_ip].end_time is None
                    or item_time > result[attack_ip].end_time
                ):
                    result[attack_ip].end_time = item_time
            else:
                new_item = BlackIP(
                    ip=attack_ip,
                    location=ip_location,
                    service_name=service_name,
                    service_port=service_port,
                    threat_level=threat_level,
                    attack_info=attack_info,
                    start_time=item_time,
                    end_time=item_time,
                    count=1,
                )
                result[attack_ip] = new_item
        except Exception as e:
            traceback.print_exc()
            logging.warning(f"parse data error: {e}")

    fr: Dict[str, BlackIP] = {}
    for ip, b in result.items():
        if b.count < 3:
            continue
        fr[ip] = b
    return fr


def update_database(records: Dict[str, BlackIP], database: str = database):
    with shelve.open(database, writeback=True) as db:
        for ip, record in records.items():
            if ip in db:
                old_record: BlackIP = db[ip]
                record.count += old_record.count
                if (
                    record.start_time is None
                    or record.start_time > old_record.start_time
                ):
                    record.start_time = old_record.start_time
                if record.end_time is None or record.end_time < old_record.end_time:
                    record.end_time = old_record.end_time
            db[ip] = record

        logging.info(f"update {len(records)} records")
        delete_count = 0
        start_time_filter = datetime.datetime.now(
            ZoneInfo("Asia/Shanghai")
        ) - datetime.timedelta(hours=store_period)
        for ip, record in db.items():
            record: BlackIP = record
            if record.end_time is None or record.end_time < start_time_filter:
                delete_count += 1
                del db[ip]
        logging.info(f"delete {delete_count} records")


def output_result(database: str = database):
    with shelve.open(database, writeback=True) as db:
        msg_list = list(db.values())
        msg_list.sort(key=lambda x: x.start_time)
        msg_list = [str(v) for v in msg_list]
        msg = "\n".join(msg_list)
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(msg)


def blackip_report(records: Dict[str, BlackIP]):
    report_url = "https://blackip.ustc.edu.cn/add.php"
    report_day = 1

    current_time = datetime.datetime.now(ZoneInfo("Asia/Shanghai"))
    lease_time = current_time + datetime.timedelta(days=report_day)

    with shelve.open(record_database, writeback=True) as db:
        for ip, record in records.items():
            try:
                record_release_time = db.get(f"record-{ip}", None)
                if (
                    record_release_time is not None
                    and current_time <= record_release_time
                ):
                    logging.info(
                        f"report skip for {ip}: release time {record_release_time}"
                    )
                    continue

                record: BlackIP = record
                params = {
                    "key": blackip_key,
                    "ip": record.ip,
                    "day": report_day,
                    "msg": record.blackip_report(),
                }
                logging.info(f"report ustc blackip: {params}")
                resp = requests.get(report_url, params=params)
                logging.info(f"report result: {resp.text}")
                db[f"record-{ip}"] = lease_time
            except Exception as e:
                traceback.print_exc()
                logging.error(f"report error: {e}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.DEBUG)
    try:
        # Step1: get recent records
        data = fire()
        # Step2: parse recent records
        records = filter_rules(data)

        # Step3: update databases:
        update_database(records=records, database=database)

        # Step4: 输出结果
        output_result(database=database)

        # Step5: 上报BlackIP
        blackip_report(records)
    except Exception as e:
        traceback.print_exc()
        logging.error(f"error: {e}")
