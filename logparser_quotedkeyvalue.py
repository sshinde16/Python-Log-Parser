import re
from datetime import datetime
from collections import Counter
from collections import defaultdict

pattern = re.compile(r'(?:[^\s"]|"(?:\\.|[^"])*")+')

def parse_field(text):
    fields = {}
    for pair in pattern.findall(text):
        key, value = pair.split("=", 1)
        if value.startswith('"'):
            value = value[1:-1]
        fields[key] = value
    return fields

def parse_line(line):
    parts = line.split(" ", 1)
    timestamp = datetime.strptime(parts[0],"%Y-%m-%dT%H:%M:%S.%fZ")
    rest = parts[1]
    return{"Timestamp": timestamp, "Fields": parse_field(rest)}

record = []
bad_lines = 0

with open("api_audit.log", "r") as f:
    for log in f:
        log = log.strip()
        # print(log)
        if not log:
            continue
        try:
            record.append(parse_line(log))
        except(ValueError, IndexError, AttributeError):
            bad_lines += 1
            print("Skipping malformed line: ", bad_lines)

print(record[0])


################## How many events of each type are there?

event_per_type = Counter()
for r in record:
    f = r["Fields"]
    event_per_type[f.get("type")] += 1
print("No. of events per type: ",event_per_type.most_common())


## For API calls only, how many of each status code?

status_per_api = Counter()
for r in record:
    f = r["Fields"]
    if f.get("type") == "api_call":
        status_per_api[f.get("status")] += 1
print("Status code per API: ", status_per_api.most_common())

#### For failed API calls (status 401 or 403), how many different endpoints did each source IP try?
# Which one stands out, and what's that pattern called?
# Filter: type is "Api_calls", and status is 401 or 403
# Key (the "for each" part): IP
# What goes inside (the "different" part): endpoints
# So the container is: defaultdict(set)

endpoints_per_ip = defaultdict(set)
for r in record:
    f = r["Fields"]
    if f.get("type") == "api_call" and f.get("status") == "401" or f.get("status") == "403":
        endpoints_per_ip[f.get("src")].add(f.get("endpoint"))

for ip, endpoint in endpoints_per_ip.items():
    print(ip, "->", len(endpoint), "endpoints: ", sorted(endpoint))


## Each device reports its firmware version in heartbeats. Which firmware versions has each device reported?
# Does any device stand out?
# type = heartbeat
# device = device name  ---> It's corresponding firmware

# output --> sensor-air-3 : 3.4.0

device_firmware = defaultdict(set)
for r in record:
    f = r["Fields"]
    if f.get("type") == "heartbeat":
        device_firmware[f.get("device")].add(f.get("firmware"))

for device, firmware in device_firmware.items():
    print("Device Name: ", device, "Firmware: ", sorted(firmware))


## Print every permission_change event, with its timestamp
# Look at who changed whose role, to what, and when.
# type=permission_change
# user, target_user, new_role


for r in record:
    f = r["Fields"]
    time = r["Timestamp"]
    if f.get("type") == "permission_change":
        user = f.get("user")
        new_user = f.get("target_user")
        new_role = f.get("new_role")
        print("At", time, user, "changed", new_user, "to", new_role)




print("")
