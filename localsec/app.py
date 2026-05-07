from flask import Flask, request, jsonify, render_template
import json
import os

app = Flask(__name__, template_folder="templates")

with open("baseline.json") as f:
    BASELINE = json.load(f)


def analyze(data):
    findings = []

    # UAC
    if data["uac"]["EnableLUA"] != 1:
        rule = BASELINE["UAC_ENABLED"]
        findings.append({
            "controle": rule["controle"],
            "nivel": rule["nivel"],
            "status": "FAIL",
            "impacto": rule["impacto"],
            "justificativa": rule["descricao"],
            "recomendacao": rule["recomendacao"]
        })
    else:
        findings.append({
            "controle": "User Account Control (UAC)",
            "nivel": "L1",
            "status": "PASS"
        })

    # Firewall
    fw_fail = any(profile["Enabled"] == False for profile in data["firewall"])
    if fw_fail:
        rule = BASELINE["FIREWALL_ENABLED"]
        findings.append({
            "controle": rule["controle"],
            "nivel": rule["nivel"],
            "status": "FAIL",
            "impacto": rule["impacto"],
            "justificativa": rule["descricao"],
            "recomendacao": rule["recomendacao"]
        })
    else:
        findings.append({
            "controle": "Windows Firewall",
            "nivel": "L1",
            "status": "PASS"
        })

    # BitLocker
    bl_fail = any(vol["ProtectionStatus"] != "On" for vol in data["bitlocker"])
    if bl_fail:
        rule = BASELINE["BITLOCKER_ENABLED"]
        findings.append({
            "controle": rule["controle"],
            "nivel": rule["nivel"],
            "status": "FAIL",
            "impacto": rule["impacto"],
            "justificativa": rule["descricao"],
            "recomendacao": rule["recomendacao"]
        })
    else:
        findings.append({
            "controle": "BitLocker",
            "nivel": "L2",
            "status": "PASS"
        })

    return findings


@app.route("/analyze", methods=["POST"])
def run_analysis():
    data = request.json
    findings = analyze(data)

    os.makedirs("output", exist_ok=True)
    with open("output/report.json", "w") as f:
        json.dump(findings, f, indent=4)

    return jsonify(findings)


@app.route("/report")
def report():
    with open("output/report.json") as f:
        findings = json.load(f)

    return render_template("report.html", findings=findings)


if __name__ == "__main__":
    app.run(debug=True)