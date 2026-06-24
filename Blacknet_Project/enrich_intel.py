import sqlite3
import requests
import json
import time

ABUSE_IPDB_API_KEY = 'DEMO_KEY' 

def get_threat_intel(ip):
    if ip == '127.0.0.1':
        return {"score": 0, "country": "Localhost", "isp": "Internal Network"}

    url = 'https://api.abuseipdb.com/api/v2/check'
    querystring = {'ipAddress': ip, 'maxAgeInDays': '90'}
    headers = {
        'Accept': 'application/json',
        'Key': ABUSE_IPDB_API_KEY
    }
    
    try:
        response = requests.get(url, headers=headers, params=querystring)
        if response.status_code == 200:
            data = response.json()['data']
            return {
                "score": data.get('abuseConfidenceScore', 0),
                "country": data.get('countryCode', 'Unknown'),
                "isp": data.get('isp', 'Unknown')
            }
        else:
            return {"score": 0, "country": "API_Error", "isp": "API_Error"}
    except Exception as e:
        return {"score": 0, "country": "Network_Error", "isp": "Network_Error"}

def update_database():
    conn = sqlite3.connect('blacknet.db')
    cursor = conn.cursor()
    
    print("[*] Upgrading Database Schema...")
    try:
        cursor.execute('ALTER TABLE attacker_logs ADD COLUMN threat_score INTEGER DEFAULT 0')
        cursor.execute('ALTER TABLE attacker_logs ADD COLUMN country TEXT DEFAULT "Unknown"')
        cursor.execute('ALTER TABLE attacker_logs ADD COLUMN isp TEXT DEFAULT "Unknown"')
    except sqlite3.OperationalError:
        print("[*] Schema already up to date.")

    cursor.execute('SELECT DISTINCT src_ip FROM attacker_logs WHERE country = "Unknown"')
    ips = cursor.fetchall()

    print(f"[*] Found {len(ips)} unique IP addresses to analyze...")

    for ip_tuple in ips:
        # We explicitly cast it to a string to absolutely prevent SQLite from crashing
        ip = str(ip_tuple)
        
        # PROOF OF LIFE PRINT STATEMENT
        print(f"[*] RUNNING NEW SCRIPT! Target IP is exactly: {ip}")
        
        intel = get_threat_intel(ip)
        
        cursor.execute('''
            UPDATE attacker_logs 
            SET threat_score = ?, country = ?, isp = ? 
            WHERE src_ip = ?
        ''', (intel['score'], intel['country'], intel['isp'], ip))
        
        time.sleep(1)

    conn.commit()
    conn.close()
    print("[+] Threat Intelligence Pipeline Complete!")

if __name__ == "__main__":
    update_database()
