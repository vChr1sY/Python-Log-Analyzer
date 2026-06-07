
file = input("What is the log file name you would like to analyze? (do not include .log)").lower()
failed_attempts = {}
sus_ips = 0

print ('-'*50)
print ("Log Analyzer - Security Tool".center(50))
print ('-'*50)
print (f"Analyzing log file: {file}.log")
print ('-'*50)


# Read sample.log line by line
with open (f"{file}.log", "r") as log_file:
    log_lines = log_file.readlines()
# Track failed login attempts per IP using a dictionary

no_lines = len(log_lines)

# Flag any IP with 3 or more failures as suspicious
for line in log_lines:
    if "FAILED" in line:
        lines = line.split()
        ip = lines[-1]
        if ip not in failed_attempts:
            failed_attempts[ip] = 1
        else:
            failed_attempts[ip] += 1


# Print a final report showing flagged IPs and their attempt counts

# Add a banner at the top like your port scanner
if failed_attempts:
    for ip in failed_attempts:
        sus_ips += 1
        attempts = failed_attempts[ip]
        print (f"ALERT: {ip} - {attempts} failed attempts ⚠️")

print ('-'*50)
print (f"Total lines anaylzed: {no_lines}")
print (f"Suspicious IPs: {sus_ips}")
print ('-'*50)
print ('Analysis Complete'.center(50))
print ('-'*50)