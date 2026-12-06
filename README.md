# 🛡️ AI Scam Shield: Detect. Explain. Prevent.

PromptWars 2026 submission. An AI-assisted tool that identifies phishing messages, fake offers, malicious links and
social-engineering attempts, explains *why* they are risky, and tells users what to do next.

## Features
- Message / email scanner, URL risk analyzer (static, never opens links), fake offer detector
- Evidence-based report: risk gauge (0-100), scam type, confidence, highlighted phrases, named tactics
- Safety actions and India reporting channels (1930, cybercrime.gov.in)
- Session dashboard (risk distribution, categories) and downloadable reports
- One-click sample cases (scams and genuine messages)

## Architecture
```
Input -> validators (clean, cap, redact) -> scam_detector + url_analyzer (weighted signals)
      -> risk_engine (score, level, category, confidence) -> ai_engine (Gemini explanation, rule fallback)
      -> safety_advisor -> Streamlit report
```
The rule engine works on its own. Gemini only explains; it cannot override the rule verdict, and API errors (e.g. 429)
fall back to rule-based explanations.

## Run locally
```bash
python -m venv venv && venv\Scripts\activate     # Windows
pip install -r requirements.txt
copy .streamlit\secrets.toml.example .streamlit\secrets.toml   # add your Gemini key (optional)
streamlit run app.py
python tests/test_engine.py
```

## Deploy (Streamlit Community Cloud)
Push to a public GitHub repo, create the app with `app.py` as entry point, and paste the contents of
`secrets.toml.example` (with your real key) into App settings -> Secrets. Never commit `secrets.toml`.

## Limitations
Heuristic detection can miss new scams or flag unusual genuine messages. The tool never declares a link safe.

##### 📸 Project Screenshots

### 1. Application Homepage
![AI Scam Shield Homepage](screenshots/homepage.png)

### 2. Scam Detection
![Scam Detection Result](screenshots/scam-detection.png)

### 3. URL Analysis
![URL Analysis](screenshots/url-analysis.png)

### 4. Risk Assessment Report
![Risk Assessment](screenshots/risk-report.png)

## 📸 Project Screenshots

### 1. Application Homepage
![AI Scam Shield Homepage](screenshots/homepage.png)

### 2. Scam Detection
![Scam Detection Result](screenshots/scam-detection.png)

### 3. URL Analysis
![URL Analysis](screenshots/url-analysis.png)

### 4. Risk Assessment Report
![Risk Assessment](screenshots/risk-report.png)
