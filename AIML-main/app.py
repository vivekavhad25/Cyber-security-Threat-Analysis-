from flask import Flask, request, render_template, jsonify
import numpy as np
import pandas as pd
import io
from datetime import datetime, timedelta

app = Flask(__name__)

def analyze_threats(log_data):
    # Convert log data to numpy array
    if isinstance(log_data, pd.DataFrame):
        data = log_data.values
        df = log_data
    else:
        data = np.array(log_data)
        df = pd.DataFrame(data)
    
    threats = []
    
    # Rule 1: Check for multiple failed login attempts
    if 'failed login' in str(data).lower():
        failed_logins = df[df['event_type'].str.contains('failed_login', case=False, na=False)]
        if len(failed_logins) >= 3:
            threats.append("multiple_failed_login_attempts")
    
    # Rule 2: Check for suspicious IP patterns
    if 'suspicious' in str(data).lower():
        threats.append("suspicious_ip_activity")
    
    # Rule 3: Check for unusual access patterns
    if 'unauthorized' in str(data).lower():
        threats.append("unauthorized_access_attempt")
    
    # Rule 4: Check for data exfiltration attempts
    if 'file_access' in str(data).lower():
        file_access = df[df['event_type'].str.contains('file_access', case=False, na=False)]
        sensitive_files = file_access[file_access['details'].str.contains('confidential|secret|password|key', case=False, na=False)]
        if not sensitive_files.empty:
            threats.append("potential_data_exfiltration")
    
    # Rule 5: Check for rapid file access patterns
    if 'file_access' in str(data).lower():
        file_access = df[df['event_type'].str.contains('file_access', case=False, na=False)]
        if len(file_access) > 10:  # More than 10 file accesses in a short period
            threats.append("rapid_file_access_pattern")
    
    # Rule 6: Check for unusual time access
    if 'timestamp' in df.columns:
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        night_access = df[df['timestamp'].dt.hour.between(0, 5)]
        if len(night_access) > 3:
            threats.append("unusual_time_access")
    
    # Rule 7: Check for multiple user sessions
    if 'user' in df.columns:
        user_sessions = df[df['event_type'].str.contains('login', case=False, na=False)]
        multiple_sessions = user_sessions.groupby('user').size()
        if any(multiple_sessions > 3):
            threats.append("multiple_user_sessions")
    
    # Rule 8: Check for system file access
    if 'file_access' in str(data).lower():
        system_files = df[df['details'].str.contains('/system/|/bin/|/etc/|/var/', case=False, na=False)]
        if not system_files.empty:
            threats.append("system_file_access_attempt")
    
    # Rule 9: Check for concurrent access from different IPs
    if 'ip_address' in df.columns and 'user' in df.columns:
        user_ips = df.groupby('user')['ip_address'].nunique()
        if any(user_ips > 2):
            threats.append("concurrent_access_from_multiple_ips")
    
    # Rule 10: Check for rapid login attempts
    if 'login' in str(data).lower():
        login_attempts = df[df['event_type'].str.contains('login', case=False, na=False)]
        if len(login_attempts) > 5:
            threats.append("rapid_login_attempts")
    
    return threats

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze():
    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'})
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'})
    
    try:
        # Read the file based on its extension
        if file.filename.endswith('.csv'):
            df = pd.read_csv(file)
        else:
            df = pd.read_csv(file, sep='\t')
        
        # Analyze the log data
        threats = analyze_threats(df)
        
        if threats:
            return jsonify({
                'status': 'Threats Detected',
                'threats': threats
            })
        else:
            return jsonify({
                'status': 'No Threats Detected',
                'threats': []
            })
            
    except Exception as e:
        return jsonify({'error': str(e)})

if __name__ == '__main__':
    app.run(debug=True) 