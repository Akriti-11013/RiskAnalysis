# RiskInDroid

A web-based Android permission risk analysis dashboard built with Flask.

## Overview

This project lets you upload Android APK files and inspect permission usage with AI-powered risk scoring.
The application provides:

- APK upload and analysis
- Permission classification into categories like declared, used, unused, and ghost permissions
- Risk scoring for Android applications
- Persistent result browsing through the results page
- AI assistant chat for reviewing analysis context and getting security recommendations

## Features

- **Analyze application**: upload an APK/ZIP file and compute a risk score
- **View results**: browse previously analyzed APKs and risk scores
- **Chat with AI**: ask security questions about the uploaded app using a RAG-enabled assistant
- **Permission metadata**: see recommended actions and app replacements for risky permissions

## Usage

1. Start the app locally and open the dashboard at `http://localhost:5001/`.
2. Choose **Analyze application** to upload an APK file or drag it into the uploader.
3. Submit the file and wait for the risk score and permission breakdown.
4. Use **View results** to browse previous analyses and inspect app details.
5. Open **Chat with AI** to ask questions about the uploaded app and generated security context.

### Screenshots

1. Dashboard and upload flow

![Dashboard screenshot](app/static/1.png)

2. Results view and analysis details

![Results screenshot](app/static/2.png)

3. Chatbot interaction and APK context

![Chatbot screenshot](app/static/3.png)

4. Permission breakdown and risk summary

![Permission breakdown screenshot](app/static/4.png)

### Live walkthrough

![RiskInDroid demo](docs/demo/web.gif)

## Requirements

- Python 3.9+
- Java 8+ (required by the APK analysis workflow)
- 7-Zip (`7z`) to extract the bundled permission database archive
- `pip` for Python dependency installation

## Local setup

1. Clone the repository into a local folder.

```bash
git clone https://github.com/Akriti-11013/RiskAnalysis.git
cd RiskInDroid
```

2. Create and activate a virtual environment.

```bash
python -m venv venv
venv\Scripts\activate  # Windows
# or
source venv/bin/activate  # macOS / Linux
```

3. Install dependencies.

```bash
python -m pip install -r requirements.txt
```

4. Ensure the permission database exists.

The app will automatically extract `app/database/permission_db.7z` into `app/database/permission_db.db` when it starts.

5. Start the app.

```bash
python app/app.py
```

6. Open the web interface.

- `http://localhost:5001/`

## Docker setup

If you prefer Docker, build and run the container from the repository root.

```bash
docker build -t riskindroid .
docker run --rm -p 80:80 riskindroid
```

Then open:

- `http://localhost/`

## Project structure

- `app/` - Flask application source, templates, static assets, and analysis modules
- `app/database/` - SQLite permission database and archive
- `app/models/` - model files and trained data
- `app/static/` - CSS, JavaScript, and frontend assets
- `app/templates/` - HTML templates for dashboard, results, details, and chatbot
- `config/` - deployment configuration for Nginx, supervisor, and uWSGI
- `Dockerfile` - container build instructions
- `requirements.txt` - Python dependencies

## Notes

- The chatbot feature uses `groq` and may require additional API credentials or environment configuration if enabled.
- If you see a missing dependency error, install the missing package and rerun the app.

## License

This project is licensed under the MIT License.
