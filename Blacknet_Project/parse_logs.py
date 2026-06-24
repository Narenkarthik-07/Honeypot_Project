import json
import sqlite3

def setup_database():
    # This creates a new file called blacknet.db if it doesn't exist
    conn = sqlite3.connect('blacknet.db')
    cursor = conn.cursor()
    
    # Create our structured table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS attacker_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            eventid TEXT,
            src_ip TEXT,
            username TEXT,
            password TEXT,
            command TEXT
        )
    ''')
    return conn, cursor

def parse_cowrie_logs():
    conn, cursor = setup_database()
    log_file_path = 'var/log/cowrie/cowrie.json'
    
    print("[*] Starting ETL Pipeline...")
    print("[*] Reading Cowrie JSON logs...")
    
    inserted_records = 0
    
    # Open and read the log file line by line
    with open(log_file_path, 'r') as file:
        for line in file:
            try:
                data = json.loads(line.strip())
                eventid = data.get('eventid', '')
                
                # We only care about login attempts and typed commands
                if eventid in ['cowrie.login.success', 'cowrie.login.failed', 'cowrie.command.input']:
                    cursor.execute('''
                        INSERT INTO attacker_logs (timestamp, eventid, src_ip, username, password, command)
                        VALUES (?, ?, ?, ?, ?, ?)
                    ''', (
                        data.get('timestamp', ''),
                        eventid,
                        data.get('src_ip', ''),
                        data.get('username', ''),
                        data.get('password', ''),
                        data.get('input', '') # Cowrie logs typed commands under the 'input' key
                    ))
                    inserted_records += 1
            except json.JSONDecodeError:
                continue # Skip broken lines safely
                
    # Save the data and close the connection
    conn.commit()
    conn.close()
    print(f"[+] Pipeline Complete! Successfully loaded {inserted_records} attack records into blacknet.db")

if __name__ == "__main__":
    parse_cowrie_logs()
