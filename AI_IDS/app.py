from flask import Flask, render_template, jsonify
import joblib
import pandas as pd
import datetime
import json
import os
import threading
from scapy.all import sniff, IP, TCP, UDP

# --- 1. DYNAMIC PATH SETUP ---
# Ithu thaan unga error-ah fix pannum. 
# Script enga irunthu run aanaalum correct-ana folder-ah eduthukkum.
base_dir = os.path.abspath(os.path.dirname(__file__))
template_dir = os.path.join(base_dir, 'templates')
static_dir = os.path.join(base_dir, 'static')

app = Flask(__name__, template_folder=template_dir, static_folder=static_dir)

# Path settings
LOG_FILE = os.path.join(base_dir, "logs", "threat_history.json")
MODEL_PATH = os.path.join(base_dir, 'models', 'ids_model.pkl')
FEATURES_PATH = os.path.join(base_dir, 'models', 'features.pkl')

# --- 2. GLOBAL STATE ---
latest_packet = {
    "size": 0, "is_encrypted": 0, "protocol": 6, 
    "tcp_flags": 16, "src_port": 80, "proto_name": "TCP", "ip_src": "0.0.0.0"
}
threat_count = 0
blocked_ips = set()

# Ensure directories exist
os.makedirs(os.path.join(base_dir, 'logs'), exist_ok=True)
if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, 'w') as f: json.dump([], f)

# --- 3. LOAD AI BRAIN ---
try:
    model = joblib.load(MODEL_PATH)
    print(f"✅ AI System Online. Model loaded from: {MODEL_PATH}")
except Exception as e:
    model = None
    print(f"⚠️ Model Warning: Run train_model.py first! Error: {e}")

# --- 4. CORE ENGINE FUNCTIONS ---

def log_incident(status, p, confidence):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = {
        "time": timestamp, 
        "event": status, 
        "src_ip": p['ip_src'],
        "port": p['src_port'],
        "proto": p['proto_name'],
        "confidence": f"{confidence:.1f}%",
        "action": "IP_BLOCK_SIMULATED" if confidence > 90 else "LOGGED_ONLY"
    }
    try:
        with open(LOG_FILE, 'r+') as f:
            data = json.load(f)
            data.insert(0, log_entry)
            f.seek(0)
            json.dump(data[:30], f, indent=4)
    except: pass

def packet_callback(packet):
    global latest_packet
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        size = len(packet)
        proto = ip_layer.proto
        src_port = 0
        tcp_flags = 0
        
        is_enc = 1 if (packet.haslayer(TCP) and (packet[TCP].dport == 443 or packet[TCP].sport == 443)) else 0
        
        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            tcp_flags = int(packet[TCP].flags)
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport

        latest_packet = {
            "size": size, "is_encrypted": is_enc, "protocol": proto,
            "tcp_flags": tcp_flags, "src_port": src_port, "ip_src": ip_layer.src,
            "proto_name": "TCP" if proto == 6 else "UDP" if proto == 17 else "ICMP"
        }

def start_sniffing():
    print("🛰️ Sniffing packets on default interface...")
    sniff(prn=packet_callback, store=0)

threading.Thread(target=start_sniffing, daemon=True).start()

# --- 5. WEB API ROUTES ---

@app.route('/')
def index():
    # Force check if file exists to avoid 500 error
    if not os.path.exists(os.path.join(template_dir, 'index.html')):
        return f"CRITICAL ERROR: index.html not found in {template_dir}", 404
    return render_template('index.html')

@app.route('/scan')
def scan():
    global threat_count
    if model is None: return jsonify({"status": "AI_OFFLINE"})
    
    p = latest_packet
    input_df = pd.DataFrame([[p['size'], p['is_encrypted'], p['protocol'], p['tcp_flags'], p['src_port']]], 
                             columns=['packet_size', 'is_encrypted', 'protocol', 'tcp_flags', 'src_port'])
    
    prediction = model.predict(input_df)[0]
    prob = model.predict_proba(input_df)[0][1] if hasattr(model, 'predict_proba') else 1.0
    conf_percent = prob * 100 if prediction == 1 else (1 - prob) * 100

    if prediction == 1:
        status = "🔴 ATTACK DETECTED!"
        threat_count += 1
        blocked_ips.add(p['ip_src'])
        log_incident(status, p, conf_percent)
    else:
        status = "🟢 SYSTEM SECURE"

    return jsonify({
        "status": status,
        "threat_level": "CRITICAL" if prediction == 1 and conf_percent > 85 else "LOW",
        "packet_details": {
            "size": f"{p['size']}B", "proto": p['proto_name'], "port": p['src_port'],
            "ip": p['ip_src'], "confidence": f"{conf_percent:.1f}%",
            "is_blocked": p['ip_src'] in blocked_ips
        },
        "total_threats": threat_count
    })

@app.route('/logs')
def get_logs():
    try:
        with open(LOG_FILE, 'r') as f:
            return jsonify(json.load(f))
    except: return jsonify([])

if __name__ == '__main__':
    print(f"🔥 Sentinel-X Dashboard: http://127.0.0.1:5000")
    app.run(host='0.0.0.0', port=5000, debug=False, use_reloader=False)