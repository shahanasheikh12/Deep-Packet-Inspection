from flask import Flask, render_template, jsonify, request, send_file
import os
import subprocess
from dpi_analyzer import DPIAnalyzer

app = Flask(__name__)

# Core DPI analyzer instance
analyzer = DPIAnalyzer()
RULES_FILE = "blocking_rules.txt"

# Default rules if rules file doesn't exist
def init_default_rules():
    if os.path.exists(RULES_FILE):
        load_rules_from_file()
    else:
        analyzer.add_block_ip("192.168.1.50")
        analyzer.add_block_app("YOUTUBE")
        save_rules_to_file()

def load_rules_from_file():
    analyzer.clear_rules()
    if not os.path.exists(RULES_FILE):
        return
    
    current_section = None
    with open(RULES_FILE, 'r') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if line.startswith('[') and line.endswith(']'):
                current_section = line
                continue
            
            if current_section == "[BLOCKED_IPS]":
                analyzer.add_block_ip(line)
            elif current_section == "[BLOCKED_APPS]":
                analyzer.add_block_app(line)
            elif current_section == "[BLOCKED_DOMAINS]":
                analyzer.add_block_domain(line)

def save_rules_to_file():
    with open(RULES_FILE, 'w') as f:
        f.write("[BLOCKED_IPS]\n")
        for ip in sorted(analyzer.blocked_ips):
            f.write(f"{ip}\n")
        f.write("\n[BLOCKED_APPS]\n")
        for app_name in sorted(analyzer.blocked_apps):
            f.write(f"{app_name}\n")
        f.write("\n[BLOCKED_DOMAINS]\n")
        for dom in sorted(analyzer.blocked_domains):
            f.write(f"{dom}\n")

# Initialize rules on start
init_default_rules()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/status', methods=['GET'])
def get_status():
    # Scan for available PCAPs in the directory
    pcap_files = [f for f in os.listdir('.') if f.endswith('.pcap')]
    
    return jsonify({
        "blocked_ips": list(analyzer.blocked_ips),
        "blocked_apps": list(analyzer.blocked_apps),
        "blocked_domains": analyzer.blocked_domains,
        "available_pcaps": pcap_files
    })

@app.route('/api/analyze', methods=['POST'])
def analyze_pcap():
    data = request.get_json() or {}
    filename = data.get("filename", "test_dpi.pcap")
    
    if not os.path.exists(filename):
        return jsonify({"error": f"File '{filename}' not found"}), 404
        
    try:
        # Run the python-based DPI engine
        output_file = "output.pcap"
        stats, packets = analyzer.process_pcap(filename, output_file)
        
        # Format stats for display
        return jsonify({
            "success": True,
            "filename": filename,
            "output_file": output_file,
            "stats": stats,
            "packets": packets
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/upload', methods=['POST'])
def upload_file():
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "Empty filename"}), 400
        
    if not file.filename.endswith('.pcap'):
        return jsonify({"error": "Only .pcap files are supported"}), 400
        
    # Save the file in the workspace
    filepath = os.path.join(".", file.filename)
    file.save(filepath)
    
    return jsonify({
        "success": True,
        "filename": file.filename,
        "message": f"Successfully uploaded {file.filename}"
    })

@app.route('/api/generate_pcap', methods=['POST'])
def generate_pcap():
    try:
        # Run the generate_test_pcap.py script
        result = subprocess.run(['python', 'generate_test_pcap.py'], capture_output=True, text=True)
        if result.returncode == 0:
            return jsonify({
                "success": True,
                "message": "Mock PCAP file regenerated successfully!"
            })
        else:
            return jsonify({
                "error": f"Failed to run generator: {result.stderr}"
            }), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/rules/add', methods=['POST'])
def add_rule():
    data = request.get_json() or {}
    rule_type = data.get("type")
    value = data.get("value", "").strip()
    
    if not rule_type or not value:
        return jsonify({"error": "Missing rule type or value"}), 400
        
    if rule_type == "ip":
        analyzer.add_block_ip(value)
    elif rule_type == "app":
        analyzer.add_block_app(value)
    elif rule_type == "domain":
        analyzer.add_block_domain(value)
    else:
        return jsonify({"error": "Invalid rule type"}), 400
        
    save_rules_to_file()
    return jsonify({"success": True, "message": f"Blocked {rule_type}: {value}"})

@app.route('/api/rules/remove', methods=['POST'])
def remove_rule():
    data = request.get_json() or {}
    rule_type = data.get("type")
    value = data.get("value", "").strip()
    
    if not rule_type or not value:
        return jsonify({"error": "Missing rule type or value"}), 400
        
    if rule_type == "ip":
        analyzer.remove_block_ip(value)
    elif rule_type == "app":
        analyzer.remove_block_app(value)
    elif rule_type == "domain":
        analyzer.remove_block_domain(value)
    else:
        return jsonify({"error": "Invalid rule type"}), 400
        
    save_rules_to_file()
    return jsonify({"success": True, "message": f"Unblocked {rule_type}: {value}"})

@app.route('/api/download', methods=['GET'])
def download_filtered():
    output_path = "output.pcap"
    if not os.path.exists(output_path):
        return "No analysis output available. Please run an inspection first.", 404
    return send_file(output_path, as_attachment=True, download_name="filtered_traffic.pcap")

if __name__ == '__main__':
    # Start the server on localhost:5000
    print("Starting DPI Engine Dashboard Web Server on http://localhost:5000")
    app.run(host='127.0.0.1', port=5000, debug=True)
