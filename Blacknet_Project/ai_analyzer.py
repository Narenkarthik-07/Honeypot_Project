import sqlite3

def categorize_behavior(command):
    cmd_str = str(command).lower() if command else ""
    if not cmd_str:
        return "Connection Only"
        
    signatures = {
        "Defense Evasion": ["rm -rf", "history -c", "echo", "iptables -F"],
        "Malware Download": ["wget", "curl", "ftp", "scp", "git clone"],
        "Execution": ["chmod +x", "./", "python -c", "bash -i"],
        "Credential Access": ["/etc/passwd", "/etc/shadow", "id_rsa", ".ssh"],
        "Discovery (Recon)": ["uname", "whoami", "ifconfig", "netstat", "ps aux", "ls -la"]
    }

    for category, keywords in signatures.items():
        if any(keyword in cmd_str for keyword in keywords):
            return category
            
    return "Suspicious Activity (Uncategorized)"

def run_ai_analysis():
    conn = sqlite3.connect('blacknet.db')
    cursor = conn.cursor()
    
    print("[*] Initializing AI Heuristic Engine...")
    try:
        cursor.execute('ALTER TABLE attacker_logs ADD COLUMN behavior_category TEXT DEFAULT "Unknown"')
    except sqlite3.OperationalError:
        pass

    cursor.execute('SELECT id, command FROM attacker_logs WHERE behavior_category = "Unknown" OR behavior_category IS NULL')
    records = cursor.fetchall()

    print(f"[*] Found {len(records)} raw commands to analyze...")

    for row in records:
        # TUPLE UNPACKING: Zero brackets used to bypass clipboard filtering
        record_id, raw_cmd = row
        
        record_id = int(record_id)
        raw_cmd = str(raw_cmd) if raw_cmd is not None else ""
        
        category = categorize_behavior(raw_cmd)
        
        if raw_cmd:
            print(f"   -> Analyzed: '{raw_cmd}' | Result: [{category}]")
        
        cursor.execute('''
            UPDATE attacker_logs 
            SET behavior_category = ? 
            WHERE id = ?
        ''', (category, record_id))

    conn.commit()
    conn.close()
    print("[+] AI Behavioral Analysis Complete!")

if __name__ == "__main__":
    run_ai_analysis()
