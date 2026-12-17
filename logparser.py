from datetime import datetime
from collections import Counter
import csv
#10.0.0.8 - - [16/Dec/2026:09:00:41 -0800] "GET /index.html HTTP/1.1" 200 9212
# import os
# print("Running from:", os.getcwd())
# print("Reading:", os.path.abspath("access.log"))
# print("Size:", os.path.getsize("access.log"), "bytes")

def parse_line(line):
    parts = line.split(" ")
    ip = parts[0]
    user = parts[2]
    ts_text = parts[3] + " " + parts[4]
    ts_text = ts_text.strip("[]")
    timestamp = datetime.strptime(ts_text, "%d/%b/%Y:%H:%M:%S %z")
    method = parts[5]
    path = parts[6]
    status = parts[8]
    data = parts[9]
    return{"Timestamp": timestamp,"Fields": {"IP": ip, "User":user, "Method": method, "Path": path, "Status":status,"Data":data}}

record = []
bad_lines = 0
with open("access.log", "r") as f:
    for log in f:
        log = log.strip()
        print(log)
        if not log:
            continue
        try:
            record.append(parse_line(log))
        except(ValueError, IndexError):
            bad_lines += 1
            print("skipping bad line", bad_lines)
print(len(record))
print(record[0])

# Find Success rate
# rate = (len(record_with_200)/total_lines)*100
record_with_200 = 0
for r in record:
    f = r["Fields"]
    if f.get("Status") == "200":
        record_with_200 += 1
    rate = (record_with_200/len(record))*100
print("Success rate: ", rate)

# How many requests used each HTTP method (GET, POST)?
requests = Counter()
for r in record:
    f = r["Fields"]
    requests[f.get("Method")] += 1

print("No. of requests using GET and POST methods: ", requests.most_common())

# What are the top 3 most requested paths?
most_used_paths = Counter()
for r in record:
    f = r["Fields"]
    most_used_paths[f.get("Path")] += 1

print("Top 3 most requested paths: ", most_used_paths.most_common(3))


#Which logged-in users made the most requests? Skip the - users.
requests = Counter()
for r in record:
    f = r["Fields"]
    if f.get("User") != "-":
        requests[f.get("User")] += 1

print("Users who made most requests: ", requests.most_common())


#Which paths returned a server error(5xx)

errors_by_path = Counter()
for r in record:
    f = r["Fields"]
    if f.get("Status"," ").startswith("5"):
        errors_by_path[f.get("Path")] += 1

print("Paths with errors: ", errors_by_path)


## Generate CSV output
columns = ["Timestamp", "IP", "User", "Method", "Path", "Status", "Data"]

with open("parsed_access.csv", "w", newline="") as out:
    writer = csv.writer(out)
    writer.writerow(columns)
    for r in record:
        f = r["Fields"]
        writer.writerow([r["Timestamp"], f["IP"], f["User"], f["Method"],f["Path"], f["Status"], f["Data"]])

print("Wrote", len(record), "rows to parsed_access.csv")