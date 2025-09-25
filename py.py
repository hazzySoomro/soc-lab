# realistic_login_anomaly.py
import random
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split

# ---------- 1) Synthetic realistic data generator ----------
def generate_synthetic_log(n=5000, start_date="2025-01-01"):
    random.seed(42)
    np.random.seed(42)

    # realistic user pool
    users = ["alice","bob","charlie","david","eve","svc_backup","svc_sync","admin","it_lead","contractor1"]
    ips_internal = [f"10.0.0.{i}" for i in range(2,60)]
    ips_vpn = [f"172.16.5.{i}" for i in range(2,40)]
    ips_public = ["45.76.12.99","203.0.113.50","198.51.100.22","185.23.45.11"]
    countries = {"10.0.0.": "Local", "172.16.": "VPN", "45.76.": "Unknown", "203.0.": "Unknown", "198.51.": "Unknown", "185.23.": "Unknown"}

    rows = []
    dt_start = datetime.fromisoformat(start_date)

    for i in range(n):
        # time distributed across 90 days
        dt = dt_start + timedelta(minutes=int(np.random.exponential(scale=60*6))) + timedelta(days=random.randint(0,89))
        user = random.choices(users, weights=[10,10,8,8,7,2,2,3,1,1])[0]
        # most users internal; small percent via VPN; tiny percent public (suspicious)
        ip_type = random.choices(["internal","vpn","public"], weights=[85,12,3])[0]
        if ip_type == "internal":
            ip = random.choice(ips_internal)
        elif ip_type == "vpn":
            ip = random.choice(ips_vpn)
        else:
            ip = random.choice(ips_public)

        # event: success or failure (4624 success, 4625 failed)
        # normal users mostly success; attackers produce more failures
        if user in ["admin","it_lead","svc_backup","svc_sync"]:
            fail_rate = 0.02
        elif user == "contractor1":
            fail_rate = 0.08
        else:
            fail_rate = 0.04

        # introduce some malicious accounts with high failure pattern
        if random.random() < 0.001:
            # simulated credential stuffing / brute force
            user = "suspicious_user_" + str(random.randint(100,999))
            fail_rate = 0.8
            ip = random.choice(ips_public)

        status = 1 if random.random() < fail_rate else 0
        event_id = 4625 if status==1 else 4624

        # logon_type (2 = interactive, 3 = network, 10 = remote/rdp)
        logon_type = random.choices([2,3,10,7], weights=[45,30,15,10])[0]

        # auth package and mfa indicator
        auth_pkg = random.choices(["NTLM","Kerberos","Negotiate","Secur32"], weights=[40,50,5,5])[0]
        mfa_used = 1 if (user in ["admin","it_lead"] and random.random() < 0.9) else (1 if random.random() < 0.1 else 0)

        # is_admin flag
        is_admin = 1 if user in ["admin","it_lead","svc_backup","svc_sync"] else 0

        country = "Local"
        for prefix, c in countries.items():
            if ip.startswith(prefix):
                country = c

        process = random.choice(["explorer.exe","powershell.exe","svchost.exe","rdpclip.exe","ssh.exe","winlogon.exe"])

        rows.append({
            "ts": dt,
            "username": user,
            "ip": ip,
            "country": country,
            "event_id": event_id,
            "logon_type": logon_type,
            "auth_pkg": auth_pkg,
            "mfa_used": mfa_used,
            "is_admin": is_admin,
            "process": process,
            "status": status  # 0 success, 1 failed
        })

    df = pd.DataFrame(rows)
    # shuffle and sort by timestamp realistically
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    df = df.sort_values("ts").reset_index(drop=True)
    return df

# ---------- 2) Create dataset ----------
df = generate_synthetic_log(5000, start_date="2025-06-01")
print("Generated rows:", len(df))
print(df.head(8).to_string(index=False))

# ---------- 3) Feature engineering ----------
df_fe = df.copy()
# numeric features directly usable
df_fe["hour"] = df_fe["ts"].dt.hour
df_fe["weekday"] = df_fe["ts"].dt.weekday

# encode categorical columns
le_user = LabelEncoder()
le_ip = LabelEncoder()
le_auth = LabelEncoder()
le_proc = LabelEncoder()

df_fe["user_id"] = le_user.fit_transform(df_fe["username"])
df_fe["ip_id"] = le_ip.fit_transform(df_fe["ip"])
df_fe["auth_id"] = le_auth.fit_transform(df_fe["auth_pkg"])
df_fe["proc_id"] = le_proc.fit_transform(df_fe["process"])

# feature set: choose features that hint anomalies
features = ["user_id", "ip_id", "hour", "weekday", "event_id", "logon_type", "auth_id", "mfa_used", "is_admin", "proc_id", "status"]
X = df_fe[features].astype(float)

# ---------- 4) Train IsolationForest ----------
model = IsolationForest(n_estimators=200, contamination=0.02, random_state=42)
model.fit(X)

df_fe["anomaly_score"] = model.decision_function(X)  # higher = more normal; lower = more anomalous
df_fe["anomaly_label"] = model.predict(X)  # -1 anomaly, 1 normal

# sort by most anomalous
anoms = df_fe[df_fe["anomaly_label"] == -1].sort_values("anomaly_score").reset_index(drop=True)
print("\nDetected anomalies (top 20):")
print(anoms[["ts","username","ip","country","hour","event_id","logon_type","mfa_used","is_admin","status","anomaly_score"]].head(20).to_string(index=False))

# ---------- 5) Example: show why these were anomalous ----------
print("\nExample anomalous explanation (first 5):\n")
for idx, row in anoms.head(5).iterrows():
    reasons = []
    if row["ip"].startswith("45.") or row["ip"].startswith("203.") or row["country"] == "Unknown":
        reasons.append("Public/unknown IP")
    if row["hour"] < 6 or row["hour"] > 22:
        reasons.append(f"Odd login hour ({int(row['hour'])})")
    if row["status"] == 1 and row["is_admin"] == 1:
        reasons.append("Failed admin login")
    if row["mfa_used"] == 0 and row["is_admin"] == 1:
        reasons.append("Admin without MFA")
    if len(reasons)==0:
        reasons.append("Unusual combination of features")
    print(f"{idx+1}. {row['ts']} | user={row['username']} | ip={row['ip']} | reasons: {', '.join(reasons)}")

# ---------- 6) Save anomalies to CSV for review ----------
anoms.to_csv("detected_anomalies.csv", index=False)
print("\nSaved detected_anomalies.csv (sample of flagged events).")
