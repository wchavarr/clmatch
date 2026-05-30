Markdown
# 📡 Akamai Client List match (clmatch)

An interactive, multi-threaded toolkit designed to cross-reference and map Akamai Client Lists against active Web Application Firewall (WAF) configurations, security policies, rate controls, and bot management rules in real-time.

Features a beautiful **Streamlit Web Interface** for visual analysis and a lightweight **CLI Tool** for pipeline automation.

---

## 🚀 Quick Setup & Execution (via venv)

Clone the project from GitHub, build the isolated sandbox environment, and install dependencies cleanly:

```bash
git clone [https://github.com/wchavarr/clmatch.git](https://github.com/wchavarr/clmatch.git)
cd clmatch
python3 -m venv venv
./venv/bin/pip install --upgrade pip
./venv/bin/pip install requests pandas streamlit edgegrid-python
🖥️ Choice 1: Launch the Web Interface
Best for interactive analysis, visual filtering, and exporting data directly from your browser.

Run the tool using the internal virtual environment python wrapper:

Bash
./venv/bin/python3 -m streamlit run clmatch.py
🐚 Choice 2: Run the CLI Script
Best for terminal junkies, scheduled automation, or quick machine audits without spinning up a web browser.

Bash
# General run (uses the 'default' edgerc section)
./venv/bin/python3 clmatch_cli.py

# Search and switch to a specific sub-account context automatically
./venv/bin/python3 clmatch_cli.py --find "NBA"

# Target a non-default profile section and specify a custom spreadsheet output name
./venv/bin/python3 clmatch_cli.py --section "production" --output "waf_matrix_audit.csv"
⚙️ Core Enhancements & Friendly Module Mappings
The engine parses deeply nested configurations to expose exact root-cause rule alignments. It maps structural protection flags into human-readable operations automatically inside the data grid views:

NETWORK_FIREWALL ➔ IP/GEO Firewall

HEADER_MANAGEMENT_CONFIG_LEVEL ➔ Pragma header configuration settings.

HEADER_MANAGEMENT_POLICY_LEVEL ➔ Pragma header policy settings.

CUSTOM_BOT_CATEGORIES ➔ Resolves and extracts the exact user-defined Custom Bot Name mapping conditions.

RATE_POLICIES ➔ Traverses nested network lists arrays to pull the precise active Rate Rule Definition Name.