from datetime import datetime
import os
from dotenv import load_dotenv
from groq import Groq

load_dotenv()

client = Groq(
    api_key=os.environ.get("GROQ_API_KEY"),
)


file = input("What is the log file name you would like to analyze? (do not include .log)").lower()
report_file = input("What file would you like the analysis to be in? (do not include .txt)").lower()
failed_attempts = {}
users_attempted = {}
timestamps = {}
report = ""
sus_ips = 0

print ('-'*50)
print ("Log Analyzer - Security Tool".center(50))
print ('-'*50)

report += '-'*50 + '\n'

print (f"Analyzing log file: {file}.log".center(50))

report += (f"Analyzed log file: {file}.log".center(50)) + "\n"

print ('-'*50)

report += '-'*50 + '\n'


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
        user = lines[-3]
        date = lines[0] 
        time = lines[1]
        date_time = (f"{date}") + (f" {time}")
        dt_object = datetime.strptime(date_time, "%Y-%m-%d %H:%M:%S")


        if ip not in failed_attempts:
            failed_attempts[ip] = 1
        else:
            failed_attempts[ip] +=1 
        
        if ip not in users_attempted:
            users_attempted[ip] = []
        
        if user not in users_attempted[ip]:
            users_attempted[ip].append(user)

        if ip not in timestamps:
            timestamps[ip] = []
        timestamps[ip].append(dt_object)




# Print a final report showing flagged IPs and their attempt counts

# Add a banner at the top like your port scanner
if failed_attempts:
    for ip in failed_attempts:
        sus_ips += 1
        attempts = failed_attempts[ip]

        report += f"ALERT: {ip} - {attempts} failed attempts ⚠️" + '\n'

        if attempts >= 3:
                
                user_attempts = users_attempted[ip]
                for user in user_attempts:

                    report += f"Usernames tried: [{user}]" + '\n'

                total_seconds_dt = timestamps[ip][0] - timestamps[ip][-1]
                total_seconds = abs(total_seconds_dt.total_seconds())
                if total_seconds < 60:

                    report += f"Alert: {ip} is triggering a rapid attack warning." + '\n'


report += '-'*50 + '\n'


report += f"Total lines anaylzed: {no_lines}" + '\n'


report += f"Suspicious IPs: {sus_ips}" + '\n'

report += "-"*50 + '\n'

with open(f"{report_file}.txt", "w")as file:
    file.write(report)

with open(f"{report_file}.txt", "r")as file:
    data_prompt = file.read()

chat_completion = client.chat.completions.create(
    messages = [
        {
            "role": "user",
            "content": (f"From the provided information please provide a analysis on the current situation, Look at this with the lens of an professional AI sec specialist. What type of attack pattern this suggests including the time the likely reason for this, how dangerous and severe this is, along side what action would benefit or should be taken currently. Data: {data_prompt}"),
        }
    ],
    model="llama-3.3-70b-versatile",
)



print("Analysis Complete.".center(50))
print('-'*50)
print(f"Report created in: {report_file}.txt".center(50))
print('-'*50)
print("Report Analysis by Groq:".center(50))
print('\n')
print(chat_completion.choices[0].message.content.center(50))
print('-'*50)
