# generate_alerts.py — Day 1: write 20 synthetic Wazuh-style alerts for agent development.
# Output: data/synthetic_alerts.json (what the agent sees) + data/ground_truth.json (answer key, agent never sees it).
# These are SYNTHETIC alerts shaped like Wazuh's JSON — not produced by the Wazuh engine. Label them that way in the README.

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

random.seed(42)  # same alerts every run, so Day 3 results are reproducible

# --- Lab constants: hosts and IPs modeled on the MO2 lab (host-only 192.168.56.x) ---
TARGET = {"id": "001", "name": "Target", "ip": "192.168.56.20"}
ATTACKER_IP = "192.168.56.10"   # Kali
ADMIN_IP = "192.168.56.1"       # Windows host
START = datetime(2026, 12, 20, 14, 0, 0, tzinfo=timezone.utc)

# --- Rule catalog: IDs, levels and descriptions match the Wazuh v4.14.10 ruleset (checked Dec 20, 2026).
#     ATT&CK mappings are simplified: Wazuh also maps 5710 to T1021.004, 5716 to T1110 (not .001),
#     5715 to T1021, and 5501 to T1078. Left as-is so the scored runs in data/ stay reproducible. ---
RULES = {
    "5710": {"level": 5, "description": "sshd: Attempt to login using a non-existent user",
             "groups": ["syslog", "sshd", "authentication_failed", "invalid_login"],
             "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"], "technique": ["Password Guessing"]}},
    "5716": {"level": 5, "description": "sshd: authentication failed.",
             "groups": ["syslog", "sshd", "authentication_failed"],
             "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"], "technique": ["Password Guessing"]}},
    "5763": {"level": 10, "description": "sshd: brute force trying to get access to the system. Authentication failed.",
             "groups": ["syslog", "sshd", "authentication_failures"],
             "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]}},
    "5715": {"level": 3, "description": "sshd: authentication success.",
             "groups": ["syslog", "sshd", "authentication_success"],
             "mitre": {"id": ["T1078"], "tactic": ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"],
                       "technique": ["Valid Accounts"]}},
    "5402": {"level": 3, "description": "Successful sudo to ROOT executed.",
             "groups": ["syslog", "sudo"],
             "mitre": {"id": ["T1548.003"], "tactic": ["Privilege Escalation", "Defense Evasion"],
                       "technique": ["Sudo and Sudo Caching"]}},
    "5501": {"level": 3, "description": "PAM: Login session opened.",
             "groups": ["pam", "syslog", "authentication_success"], "mitre": None},
}

# --- Log line templates: what full_log looks like in /var/log/auth.log for each rule ---
def full_log(rule_id, ts, user, srcip):
    stamp = ts.strftime("%b %d %H:%M:%S")
    pid = random.randint(1000, 9999)
    lines = {
        "5710": f"{stamp} Target sshd[{pid}]: Invalid user {user} from {srcip} port {random.randint(40000, 60000)}",
        "5716": f"{stamp} Target sshd[{pid}]: Failed password for {user} from {srcip} port {random.randint(40000, 60000)} ssh2",
        "5763": f"{stamp} Target sshd[{pid}]: Failed password for {user} from {srcip} port {random.randint(40000, 60000)} ssh2",
        "5715": f"{stamp} Target sshd[{pid}]: Accepted password for {user} from {srcip} port {random.randint(40000, 60000)} ssh2",
        "5402": f"{stamp} Target sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/bin/bash",
        "5501": f"{stamp} Target sshd[{pid}]: pam_unix(sshd:session): session opened for user {user}(uid=1000) by (uid=0)",
    }
    return lines[rule_id]

# --- Alert builder: one Wazuh-shaped alert dict ---
def make_alert(n, rule_id, ts, user, srcip):
    rule = {"id": rule_id, **{k: v for k, v in RULES[rule_id].items() if v is not None}}
    return {
        "id": f"synthetic-{n:03d}",
        "timestamp": ts.isoformat(),
        "rule": rule,
        "agent": TARGET,
        "manager": {"name": "wazuh-server"},
        "data": {"srcip": srcip, "srcuser": user} if srcip else {"dstuser": "root", "srcuser": user},
        "location": "/var/log/auth.log",
        "full_log": full_log(rule_id, ts, user, srcip),
    }

# --- Scenario: (minutes offset, rule, user, srcip, ground-truth label) ---
# Malicious story: Kali brute-forces SSH, gets in as "labuser", escalates with sudo. Benign: admin activity + one typo.
SCENARIO = [
    (0.0, "5501", "mo", ADMIN_IP, "benign"),
    (0.1, "5715", "mo", ADMIN_IP, "benign"),
    (3.0, "5716", "mo", ADMIN_IP, "benign"),        # admin typo, single failure
    (3.2, "5715", "mo", ADMIN_IP, "benign"),
    (10.0, "5710", "admin", ATTACKER_IP, "malicious"),
    (10.1, "5710", "test", ATTACKER_IP, "malicious"),
    (10.2, "5710", "oracle", ATTACKER_IP, "malicious"),
    (10.3, "5716", "labuser", ATTACKER_IP, "malicious"),
    (10.4, "5716", "labuser", ATTACKER_IP, "malicious"),
    (10.5, "5716", "labuser", ATTACKER_IP, "malicious"),
    (10.6, "5716", "labuser", ATTACKER_IP, "malicious"),
    (10.7, "5716", "labuser", ATTACKER_IP, "malicious"),
    (10.8, "5763", "labuser", ATTACKER_IP, "malicious"),
    (11.5, "5715", "labuser", ATTACKER_IP, "malicious"),  # compromise: success after brute force
    (11.6, "5501", "labuser", ATTACKER_IP, "malicious"),
    (12.0, "5402", "labuser", None, "malicious"),         # privilege escalation
    (20.0, "5501", "mo", ADMIN_IP, "benign"),
    (20.1, "5715", "mo", ADMIN_IP, "benign"),
    (21.0, "5402", "mo", None, "benign"),                 # admin's normal sudo
    (30.0, "5716", "mo", ADMIN_IP, "benign"),        # second isolated typo
]

# --- Build + write: alerts file for the agent, separate answer key for scoring ---
def main():
    alerts, truth = [], []
    for n, (mins, rule_id, user, srcip, label) in enumerate(SCENARIO, start=1):
        ts = START + timedelta(minutes=mins)
        alert = make_alert(n, rule_id, ts, user, srcip)
        alerts.append(alert)
        truth.append({"id": alert["id"], "rule_id": rule_id, "label": label})

    out = Path("data")
    out.mkdir(exist_ok=True)
    (out / "synthetic_alerts.json").write_text(json.dumps(alerts, indent=2))
    (out / "ground_truth.json").write_text(json.dumps(truth, indent=2))

    mal = sum(t["label"] == "malicious" for t in truth)
    print(f"Wrote {len(alerts)} alerts ({mal} malicious, {len(alerts) - mal} benign) to data/")

if __name__ == "__main__":
    main()
