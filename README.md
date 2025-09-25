# 🔐 Realistic Login Anomaly Detection (SOC Lab)

## 📌 Purpose
This project simulates **Windows login events** (like those seen in a SOC environment), performs **feature engineering**, and applies the **Isolation Forest ML algorithm** to detect anomalous login attempts.

In short:  
➡️ Generate fake logs → Feed them into ML → Detect suspicious/abnormal logins.

---

## ⚙️ Functionality Breakdown

### **1. Synthetic Data Generator**
- `generate_synthetic_log()` creates ~5000 fake login events.  
- Each row = one login attempt with fields:
  - `username` → alice, bob, admin, contractor1, service accounts, etc.  
  - `ip` → internal (10.x), VPN (172.16.x), or public (suspicious).  
  - `event_id` → 4624 (success), 4625 (failure).  
  - `logon_type` → 2 (interactive), 3 (network), 10 (RDP), 7 (unlock).  
  - `auth_pkg` → Kerberos, NTLM, etc.  
  - `mfa_used` → 0/1 (MFA enabled or not).  
  - `is_admin` → 0/1 (privileged or not).  
  - `process` → process that initiated login (explorer.exe, ssh.exe, etc.).  
  - `status` → 0 = success / 1 = failure.  

📊 **Realistic distribution**:  
- Normal users → mostly successful logins.  
- Service accounts → very low failure rate.  
- Contractors/suspicious users → higher failure rates.  
- Rare brute-force attempts injected from public IPs.

---

### **2. Feature Engineering**
- Extract **hour** and **weekday** from timestamps.  
- Encode categorical fields (`username`, `IP`, `auth_pkg`, `process`).  
- Build a feature matrix for ML.

---

### **3. Anomaly Detection**
- Uses **Isolation Forest**:  
  ```python
  IsolationForest(n_estimators=200, contamination=0.02)
