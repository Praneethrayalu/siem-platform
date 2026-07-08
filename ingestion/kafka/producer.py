from confluent_kafka import Producer
import json
import time
import random
from datetime import datetime

# Kafka configuration
conf = {
    'bootstrap.servers': 'localhost:9092',
    'client.id': 'siem-endpoint-simulator'
}

producer = Producer(conf)

def delivery_report(err, msg):
    if err is not None:
        print(f"Message delivery failed: {err}")
    else:
        pass # print(f"Message delivered to {msg.topic()} [{msg.partition()}]")

def generate_windows_log():
    event_codes = [4624, 4625, 4688, 4672, 1]
    return {
        "timestamp": datetime.utcnow().isoformat(),
        "host": f"WIN-DESKTOP-{random.randint(10,99)}",
        "EventCode": random.choice(event_codes),
        "source": "WinEventLog:Security",
        "message": "Simulated Windows Event"
    }

def generate_network_log():
    return {
        "timestamp": datetime.utcnow().isoformat(),
        "src_ip": f"192.168.1.{random.randint(2,254)}",
        "dest_ip": f"{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}",
        "dest_port": random.choice([80, 443, 53, 22, 3389]),
        "protocol": "TCP",
        "bytes_out": random.randint(100, 5000)
    }

topics = ["windows_logs", "network_logs", "auth_logs"]

def run_simulation():
    print("Starting Endpoint Log Simulation to Kafka...")
    try:
        while True:
            # Send Windows log
            win_log = generate_windows_log()
            producer.produce("windows_logs", key=win_log["host"], value=json.dumps(win_log), callback=delivery_report)
            
            # Send Network log
            net_log = generate_network_log()
            producer.produce("network_logs", key=net_log["src_ip"], value=json.dumps(net_log), callback=delivery_report)
            
            producer.poll(0)
            time.sleep(random.uniform(0.1, 1.0))
    except KeyboardInterrupt:
        print("Stopping simulation...")
    finally:
        producer.flush()

if __name__ == "__main__":
    run_simulation()
