#!/usr/bin/env python3

import hashlib
import os
import subprocess
import time
import json
import random

from flask import Flask, jsonify, make_response, render_template, request
from model import Apk, db
from RiskInDroid import RiskInDroid
from sqlalchemy import cast
from sqlalchemy.sql import text
from werkzeug.exceptions import BadRequest, UnprocessableEntity
from werkzeug.utils import secure_filename
from groq import Groq
from dotenv import load_dotenv

load_dotenv()
client = Groq()

ALLOWED_EXTENSIONS = {"apk", "zip"}
recommended_json = {}
info_json = {}

def create_app():
    global recommended_json
    global info_json
    _json = []
    with open(
        os.path.join(os.path.dirname(os.path.realpath(__file__)), "risk_permissions.json"),
        "r",
    ) as file:
        _json = json.load(file)

    for i in range(len(_json)):
        recommended_json[_json[i]['permission'].split('.')[-1]] = _json[i]

    with open(
        os.path.join(os.path.dirname(os.path.realpath(__file__)), "info.json"),
        "r",
    ) as file:
        _info_list = json.load(file)
        for item in _info_list:
            info_json[item["permission"]] = item

    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.urandom(24)
    app.config["UPLOAD_DIR"] = os.path.join(
        os.path.dirname(os.path.realpath(__file__)), "upload"
    )
    app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024

    app.config["DB_DIRECTORY"] = os.path.join(
        os.path.dirname(os.path.realpath(__file__)), "database"
    )
    app.config["DB_7Z_PATH"] = os.path.join(
        os.path.dirname(os.path.realpath(__file__)), "database", "permission_db.7z"
    )
    app.config["DB_PATH"] = os.path.join(
        os.path.dirname(os.path.realpath(__file__)), "database", "permission_db.db"
    )

    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + app.config["DB_PATH"]
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    # Establish the database connection.
    db.init_app(app)

    # Create the upload directory (if not already existing).
    if not os.path.exists(app.config["UPLOAD_DIR"]):
        os.makedirs(app.config["UPLOAD_DIR"])

    # Check if the database file is already extracted from the archive,
    # otherwise extract it.
    if not os.path.isfile(app.config["DB_PATH"]):
        instruction = '7z x "{0}" -o"{1}"'.format(
            app.config["DB_7Z_PATH"], app.config["DB_DIRECTORY"]
        )
        subprocess.run(instruction, shell=True)

    return app


application = create_app()
apk_context_storage = {}


def check_if_valid_file_name(file_name):
    return (
        "." in file_name and file_name.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


@application.after_request
def add_cache_header(response):
    response.headers["Cache-Control"] = (
        "public, max-age=0, no-cache, no-store, must-revalidate"
    )
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


@application.errorhandler(400)
@application.errorhandler(422)
@application.errorhandler(500)
def application_error(error):
    return make_response(jsonify(str(error)), error.code)


@application.route("/", methods=["GET"], strict_slashes=False)
def home():
    return render_template("index.html")


@application.route("/results", methods=["GET"], strict_slashes=False)
def results():
    return render_template("results.html")


@application.route("/chatbot", methods=["GET"], strict_slashes=False)
def chatbot_page():
    return render_template("chatbot.html")


@application.route("/chatbot", methods=["POST"], strict_slashes=False)
def chatbot():
    message = request.form.get("message", "")
    file = request.files.get("file")
    
    # Use remote_addr as a simple session key for local usage
    session_id = request.remote_addr
    
    if file and check_if_valid_file_name(file.filename):
        filename = secure_filename(file.filename)
        file_path = os.path.join(
            application.config["UPLOAD_DIR"],
            "{0}_{1}".format(time.strftime("%H-%M-%S_%d-%m-%Y"), filename),
        )
        file.save(file_path)

        rid = RiskInDroid()
        permissions = rid.get_permission_json(file_path)
        risk_score = rid.calculate_risk(rid.get_feature_vector_from_json(permissions))
        md5 = md5sum(file_path)
        
        # Build strict context for RAG
        context = f"Filename: {filename}\n"
        context += f"MD5: {md5}\n"
        context += f"Risk Score: {risk_score:.2f} / 100\n\n"
        
        all_perms = set()
        for cat in ["declared", "requiredAndUsed", "requiredButNotUsed", "notRequiredButUsed"]:
            all_perms.update(permissions.get(cat, []))
        
        context += "Raw Permission Metadata for AI Synthesis:\n"
        for perm in all_perms:
            if perm in info_json:
                p_info = info_json[perm]
                context += f"[{perm}] Description: {p_info.get('description', '')} Recommendations: {' '.join(p_info.get('recommendations', []))} Alternatives: {' '.join(p_info.get('safe_alternatives', []))}\n"

        context += "\nRiskInDroid Categorized Permission Lists:\n"
        for cat in ["declared", "requiredAndUsed", "requiredButNotUsed", "notRequiredButUsed"]:
            perms = permissions.get(cat, [])
            label = cat.replace("requiredAndUsed", "Required and Used").replace("requiredButNotUsed", "Required but Not Used").replace("notRequiredButUsed", "Not Required but Used (Ghost)").capitalize()
            context += f"{label}({len(perms)} permissions):\n"
            for p in perms:
                context += f"{p}\n"
            context += "\n"
        
        # Store context in memory
        apk_context_storage[session_id] = context
    
    # Retrieve last analyzed APK context for this session
    context = apk_context_storage.get(session_id, "")

    if not context and not message:
        return jsonify({"response": "Please type a question or upload an APK to get started."}), 400

    try:
        if context:
            system_prompt = (
                "You are CODEZEN AI, an Advanced RAG-based Security Auditor. Your task is to provide a clean, professionally formatted security audit report using Markdown.\n\n"
                "### **STRICT RULES**:\n"
                "1. ONLY use the information provided in the Context below. DO NOT use example names like 'example.exe', 'example.apk', or 'malicious_app.apk'.\n"
                "2. If the Context says the filename is 'Facebook_Lite...', use THAT EXACT filename.\n"
                "3. If you do not see a specific piece of information in the context, do not make it up.\n"
                "4. NEVER use placeholders in your final response.\n\n"
                "Structure your response EXACTLY as follows:\n\n"
                "### **Security Audit Summary**\n"
                "- **Filename**: `[Exact Filename from Context]`\n"
                "- **MD5**: `[Exact MD5 from Context]`\n"
                "- **Risk Score**: **[Exact Risk Score from Context] / 100**\n\n"
                "#### **🔍 Risk Analysis & Description**\n"
                "[Provide a bulleted list of security implications based ONLY on the detected permissions and metadata from Context.]\n\n"
                "#### **🛡️ Actionable Recommendations**\n"
                "[Provide a bulleted list of specific actionable steps from the Context metadata.]\n\n"
                "#### **💡 Safe Alternatives**\n"
                "- [Provide a bulleted list of **ACTUAL APPLICATION NAMES** (e.g., Firefox, Signal, Amaze File Manager, DuckDuckGo) found in the Alternatives metadata. DO NOT provide generic advice like 'use system apps'; list the specific names of the alternative apps provided in the context.]\n\n"

                "#### **📊 Permission Breakdown**\n"
                "**1. Declared ([Count] permissions)**\n"
                "- [Bullet points from Context]\n\n"
                "**2. Required and Used (Exploited) ([Count] permissions)**\n"
                "- [Bullet points from Context]\n\n"
                "**3. Required but Not Used (Useless) ([Count] permissions)**\n"
                "- [Bullet points from Context]\n\n"
                "**4. Not Required but Used (Ghost) ([Count] permissions)**\n"
                "- [Bullet points from Context]\n\n"
                "DO NOT add any conversational filler."
            )
            user_prompt = f"Context:\n{context}\n\nUser Message: {message}" if message else f"Context:\n{context}\n\nPlease provide the full security audit summary."
        else:
            system_prompt = (
                "You are CODEZEN AI, a security-focused assistant. Answer the user's questions clearly and directly."
                " If the user asks about Android app permissions, provide general guidance on permissions, risks, and safe practices."
            )
            user_prompt = message

        completion = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ]
        )
        response_text = completion.choices[0].message.content
        return jsonify({"response": response_text})
    except Exception as e:
        return jsonify({"response": f"Error generating insights: {str(e)}"}), 500


@application.route("/upload", methods=["POST"], strict_slashes=False)
def upload_apk():
    # The POST request must contain a valid file.
    if "file" not in request.files:
        raise BadRequest("No file uploaded")
    file = request.files["file"]
    if not file.filename.strip():
        raise BadRequest("No file uploaded")

    if file and check_if_valid_file_name(file.filename):
        filename = secure_filename(file.filename)

        file_path = os.path.join(
            application.config["UPLOAD_DIR"],
            "{0}_{1}".format(time.strftime("%H-%M-%S_%d-%m-%Y"), filename),
        )
        file.save(file_path)

        rid = RiskInDroid()

        permissions = rid.get_permission_json(file_path)

        recommended = []
        for permission in permissions['declared']:
            if permission.split(".")[-1] in recommended_json:
                recommended = recommended + recommended_json[permission.split(".")[-1]]['replacement_apps']
        for permission in permissions['requiredAndUsed']:
            if permission.split(".")[-1] in recommended_json:
                recommended = recommended + recommended_json[permission.split(".")[-1]]['replacement_apps']
        for permission in permissions['requiredButNotUsed']:
            if permission.split(".")[-1] in recommended_json:
                recommended = recommended + recommended_json[permission.split(".")[-1]]['replacement_apps']
        random.shuffle(recommended)

        description = []
        recommendation = []
        for permission in permissions['requiredAndUsed']:
            if permission.split(".")[-1] in recommended_json:
                description = description + [recommended_json[permission.split(".")[-1]]['description']]
                recommendation = recommendation + recommended_json[permission.split(".")[-1]]['recommendations']
        for permission in permissions['requiredButNotUsed']:
            if permission.split(".")[-1] in recommended_json:
                description = description + [recommended_json[permission.split(".")[-1]]['description']]
                recommendation = recommendation + recommended_json[permission.split(".")[-1]]['recommendations']
        for permission in permissions['notRequiredButUsed']:
            if permission.split(".")[-1] in recommended_json:
                description = description + [recommended_json[permission.split(".")[-1]]['description']]
                recommendation = recommendation + recommended_json[permission.split(".")[-1]]['recommendations']

        try:
            response = {
                "name": filename,
                "md5": md5sum(file_path),
                "risk": round(
                    rid.calculate_risk(rid.get_feature_vector_from_json(permissions)),
                    3,
                ),
                "permissions": [
                    val
                    for val in list(
                        map(
                            lambda x: {"cat": "Declared", "name": x},
                            permissions["declared"],
                        )
                    )
                    + list(
                        map(
                            lambda x: {"cat": "Required and Used", "name": x},
                            permissions["requiredAndUsed"],
                        )
                    )
                    + list(
                        map(
                            lambda x: {"cat": "Required but Not Used", "name": x},
                            permissions["requiredButNotUsed"],
                        )
                    )
                    + list(
                        map(
                            lambda x: {"cat": "Not Required but Used", "name": x},
                            permissions["notRequiredButUsed"],
                        )
                    )
                ],
                "description": " ".join(description),
                "recommendation": " ".join(recommendation),
                "recommended": ",".join(recommended[:5]),
            }
            return make_response(jsonify(response))
        except Exception:
            raise BadRequest("The uploaded file is not valid")
    else:
        raise UnprocessableEntity("The uploaded file is not valid")


@application.route("/apks", methods=["GET"], strict_slashes=False)
def get_apks():
    query = Apk.query

    if request.args.get("sort") and request.args.get("sort_dir"):
        query = query.order_by(
            text(
                "{0} {1}".format(request.args.get("sort"), request.args.get("sort_dir"))
            )
        )

    if request.args.get("namefil"):
        fil = request.args.get("namefil").replace("%", "\\%").replace("_", "\\_")
        query = query.filter(Apk.name.ilike("%{0}%".format(fil), "\\"))

    if request.args.get("md5fil"):
        fil = request.args.get("md5fil").replace("%", "\\%").replace("_", "\\_")
        query = query.filter(Apk.md5.ilike("%{0}%".format(fil), "\\"))

    if request.args.get("riskfil"):
        fil = request.args.get("riskfil").replace("%", "\\%").replace("_", "\\_")
        query = query.filter(cast(Apk.risk, db.String).ilike("%{0}%".format(fil), "\\"))

    pag = query.paginate()

    item_list = []

    for item in pag.items:
        item_list.append({"name": item.name, "md5": item.md5, "risk": item.risk})

    response = {"current_page": pag.page, "last_page": pag.pages, "data": item_list}

    return make_response(jsonify(response))


@application.route("/details", methods=["GET", "POST"], strict_slashes=False)
def get_apk_details():
    if request.method == "GET":
        try:
            # An exception will be thrown if the query string doesn't contain an md5.
            md5 = request.args["md5"]
            apk = db.session.get(Apk, md5)
            response = {
                "name": apk.name,
                "md5": apk.md5,
                "risk": apk.risk,
                "type": apk.type,
                "source": apk.source,
                "permissions": [
                    val
                    for val in list(
                        map(
                            lambda x: {"cat": "Declared", "name": x.name},
                            apk.declared_permissions,
                        )
                    )
                    + list(
                        map(
                            lambda x: {"cat": "Required and Used", "name": x.name},
                            apk.required_and_used_permissions,
                        )
                    )
                    + list(
                        map(
                            lambda x: {"cat": "Required but Not Used", "name": x.name},
                            apk.required_but_not_used_permissions,
                        )
                    )
                    + list(
                        map(
                            lambda x: {"cat": "Not Required but Used", "name": x.name},
                            apk.not_required_but_used_permissions,
                        )
                    )
                ],
            }
            return make_response(jsonify(response))
        except Exception:
            raise BadRequest("Unable to get details for the specified application")

    if request.method == "POST":
        response = {
            "name": request.form["name"],
            "md5": request.form["md5"],
            "risk": request.form["risk"],
            "permissions": request.form["permissions"],
            "description": request.form["description"],
            "recommendation": request.form["recommendation"],
            "recommended": request.form["recommended"],
        }
        return render_template("details.html", apk=response)


def md5sum(file_path, block_size=65536):
    md5_hash = hashlib.md5()
    with open(file_path, "rb") as filename:
        for chunk in iter(lambda: filename.read(block_size), b""):
            md5_hash.update(chunk)
    return md5_hash.hexdigest()


if __name__ == "__main__":
    application.run(host="0.0.0.0", port=5001)
