import os
import re
import time
import requests
import pandas as pd
import streamlit as st
from akamai.edgegrid import EdgeGridAuth
from configparser import ConfigParser
from urllib.parse import urljoin
from concurrent.futures import ThreadPoolExecutor
from streamlit.runtime.scriptrunner import add_script_run_ctx, get_script_run_ctx

# --- VERSION INFO ---
VERSION = "34.0"

# --- PAGE SETTINGS ---
st.set_page_config(
    page_title="Akamai Client List match",
    page_icon="📡",
    layout="wide"
)

# --- HELPER: GET HOST FROM EDGERC ---
def get_host_from_edgerc(section_name):
    try:
        config = ConfigParser()
        config.read(os.path.expanduser("~/.edgerc"))
        return config.get(section_name, 'host').strip()
    except:
        return "akab-x6dk72mqodpsifbf-7lp2db7eatl5c5at.luna.akamaiapis.net"

# --- CORE FETCH ENGINE (THREAD-SAFE) ---
def fetch_akamai_data_worker(path, s_key, section):
    host = get_host_from_edgerc(section)
    base_url = f"https://{host}/"
    url = urljoin(base_url, path)
    params = {'accountSwitchKey': s_key.strip()} if s_key and s_key.strip() else {}
    
    for attempt in range(2):
        try:
            auth = EdgeGridAuth.from_edgerc(os.path.expanduser("~/.edgerc"), section)
            response = requests.get(url, auth=auth, params=params, timeout=15)
            if response.status_code == 429:
                time.sleep(25)
                continue
            return response.json() if response.status_code == 200 else None
        except: 
            return None
    return None

def force_list(data):
    if isinstance(data, list): return data
    if isinstance(data, dict):
        for key in ['streams', 'origins', 'items', 'content', 'usage', 'protections', 'categories', 'customDefinedBotIds', 'conditions', 'value', 'ratePolicies', 'additionalMatchOptions', 'values']:
            if key in data and isinstance(data[key], list): return data[key]
    return []

# --- SIDEBAR: SAFE ACCOUNT LOOKUP SEARCH ---
st.sidebar.title("🔍 Account Search")

try:
    cp = ConfigParser()
    cp.read(os.path.expanduser("~/.edgerc"))
    sections = cp.sections()
except:
    sections = ["default"]

section_name = st.sidebar.selectbox("Edgerc Section", sections, index=0)

with st.sidebar.form("client_list_search"):
    account_query = st.text_input("Type Account Name:", placeholder="e.g. NBA")
    submit_search = st.form_submit_button("🔍 Find Account")

if submit_search and account_query:
    if len(account_query) >= 3:
        path = f"/identity-management/v3/api-clients/self/account-switch-keys?search={account_query}"
        data = fetch_akamai_data_worker(path, "", section_name)
        if data:
            st.session_state['cl_search_results'] = {item.get('accountName'): item.get('accountSwitchKey') for item in data}
        else:
            st.sidebar.error("No accounts found.")

selected_name = None
switch_key = ""

if 'cl_search_results' in st.session_state and st.session_state['cl_search_results']:
    res = st.session_state['cl_search_results']
    selected_name = st.sidebar.selectbox("Match Found:", list(res.keys()))
    switch_key = res[selected_name]
else:
    switch_key = st.sidebar.text_input("Manual Switch Key:", value="")

# --- MAIN SCREEN UI CONTENT ---
st.title("📡 Akamai Client List match")
display_account = selected_name if selected_name else ("Primary Account" if not switch_key else switch_key)
st.markdown(f"#### 🏢 Current Context: **{display_account}**")
st.caption(f"Account Key: {switch_key if switch_key else 'Primary Direct'} | v{VERSION}")

if "active_cl_key" not in st.session_state: 
    st.session_state["active_cl_key"] = ""

if switch_key != st.session_state["active_cl_key"]:
    st.session_state["active_cl_key"] = switch_key
    if "master_cl_df" in st.session_state: 
        del st.session_state["master_cl_df"]

# --- STANDALONE TRIGGER BUTTON ---
sync_button = st.button("🔄 Sync Master Client List Audit", type="primary", use_container_width=True)

if sync_button:
    status_text = st.empty()
    log_area = st.empty()
    log_lines = []

    def update_logs(msg):
        log_lines.append(f"[{time.strftime('%H:%M:%S')}] {msg}")
        log_area.code("\n".join(log_lines))

    status_text.markdown("### 🚀 Starting Multi-Threaded Audit Workflow...")
    ctx = get_script_run_ctx()

    flattened_rows = []
    bot_categories_cache = {}  
    custom_bots_cache = {}      
    rate_policies_cache = {}  

    update_logs("Fetching primary Client Lists from account...")
    raw_lists = fetch_akamai_data_worker("/client-list/v1/lists", switch_key, section_name)
    client_lists = force_list(raw_lists)

    if not client_lists:
        st.warning("⚠️ No Client Lists discovered under this profile context.")
    else:
        # ------------------------------------------------------------
        # SUB-WORKER: Fetch and cache all bot assets for a config version
        # ------------------------------------------------------------
        def populate_bot_cache_for_config(config_id, version, config_name):
            cache_key = (str(config_id), str(version))
            if cache_key in bot_categories_cache:
                return

            update_logs(f"📥 Pulling Bot Categories for WAF: `{config_name}` (v{version})")
            cat_path = f"/appsec/v1/configs/{config_id}/versions/{version}/custom-bot-categories"
            cat_data = fetch_akamai_data_worker(cat_path, switch_key, section_name)
            categories = force_list(cat_data.get("categories") if cat_data else [])
            bot_categories_cache[cache_key] = categories

            all_bot_ids = set()
            for cat in categories:
                meta = cat.get("metadata", {})
                custom_ids = force_list(meta.get("customDefinedBotIds", []))
                for bid in custom_ids:
                    all_bot_ids.add(bid)

            if all_bot_ids:
                def fetch_single_bot_details(bot_id):
                    bot_path = f"/appsec/v1/configs/{config_id}/versions/{version}/custom-defined-bots/{bot_id}"
                    return bot_id, fetch_akamai_data_worker(bot_path, switch_key, section_name)

                with ThreadPoolExecutor(max_workers=10) as cache_executor:
                    for t in cache_executor._threads:
                        add_script_run_ctx(t, ctx)
                    bot_details_results = list(cache_executor.map(fetch_single_bot_details, all_bot_ids))

                for bot_id, detail_payload in bot_details_results:
                    if detail_payload:
                        custom_bots_cache[(str(config_id), str(version), str(bot_id))] = detail_payload

        # ------------------------------------------------------------
        # SUB-WORKER: Fetch and cache rate policies for a config version
        # ------------------------------------------------------------
        def populate_rate_cache_for_config(config_id, version, config_name):
            cache_key = (str(config_id), str(version))
            if cache_key in rate_policies_cache:
                return

            update_logs(f"📥 Pulling Rate Policies for WAF: `{config_name}` (v{version})")
            rate_path = f"/appsec/v1/configs/{config_id}/versions/{version}/rate-policies"
            rate_data = fetch_akamai_data_worker(rate_path, switch_key, section_name)
            policies = force_list(rate_data.get("ratePolicies") if rate_data else [])
            rate_policies_cache[cache_key] = policies

        # ------------------------------------------------------------
        # PRE-SCAN LAYER: Scan lists via multi-threading concurrently
        # ------------------------------------------------------------
        update_logs(f"🔍 Mapping {len(client_lists)} lists concurrently to identify context footprints...")
        unique_config_versions = {}
        usage_payloads_by_list = {}

        def pre_scan_worker(cl_item):
            list_id = cl_item.get("listId")
            usage_data = fetch_akamai_data_worker(f"/client-list/v1/lists/{list_id}/usage", switch_key, section_name)
            return list_id, force_list(usage_data)

        with ThreadPoolExecutor(max_workers=10) as pre_scan_executor:
            for t in pre_scan_executor._threads:
                add_script_run_ctx(t, ctx)
            pre_scan_results = list(pre_scan_executor.map(pre_scan_worker, client_lists))

        for list_id, usage_blocks in pre_scan_results:
            usage_payloads_by_list[list_id] = usage_blocks
            for block in usage_blocks:
                config_id = block.get("configId")
                config_name = block.get("configName", "Unknown")
                prod_block = block.get("production", {})
                version = prod_block.get("version")
                
                if not config_id and "configUri" in block:
                    match = re.search(r'/configs/(\d+)', block.get("configUri", ""))
                    if match: config_id = match.group(1)

                if config_id and version:
                    unique_config_versions[(str(config_id), str(version))] = config_name

        # Warm up caches sequentially
        if unique_config_versions:
            update_logs(f"🎯 Discovered {len(unique_config_versions)} unique WAF contexts. Building memory caches...")
            for (c_id, v_num), c_name in unique_config_versions.items():
                populate_bot_cache_for_config(c_id, v_num, c_name)
                populate_rate_cache_for_config(c_id, v_num, c_name)
        else:
            update_logs("No active WAF security module links discovered during pre-scan.")

        # ------------------------------------------------------------
        # CORE MATRIX PARSER LAYER (Multi-Threaded Execution Pass)
        # ------------------------------------------------------------
        update_logs("⚡ Cross-referencing list assignments concurrently against cached models...")

        def core_matrix_worker(cl_item):
            list_id = cl_item.get("listId")
            list_name = cl_item.get("name", "Unnamed")
            local_rows = []
            
            usage_blocks = usage_payloads_by_list.get(list_id, [])
            
            if not usage_blocks:
                local_rows.append({
                    "List Name": list_name,
                    "List ID": list_id,
                    "Config Name": "🟢 Orphaned / Unused",
                    "Policy ID": "N/A",
                    "Policy Name": "N/A",
                    "Protection Module": "N/A",
                    "Active Version": "N/A",
                    "Specific Module Rule Target": "N/A"
                })
            else:
                for block in usage_blocks:
                    config_name = block.get("configName", "Unknown")
                    policy_id = block.get("policyId", "Unknown")
                    policy_name = block.get("policyName", "Unknown")
                    
                    config_id = block.get("configId")
                    if not config_id and "configUri" in block:
                        match = re.search(r'/configs/(\d+)', block.get("configUri", ""))
                        if match: config_id = match.group(1)

                    prod_block = block.get("production", {})
                    prod_version = str(prod_block.get("version", "N/A"))
                    prod_protections = force_list(prod_block.get("protections", []))
                    
                    if prod_protections:
                        for prot in prod_protections:
                            raw_module = prot.get("protection", "Unknown")
                            matching_targets = []
                            
                            c_key = (str(config_id), str(prod_version))
                            
                            # --- LEG A: CUSTOM BOT POLICY LOOKUP ---
                            if raw_module == "CUSTOM_BOT_CATEGORIES" and config_id and prod_version != "N/A":
                                categories = bot_categories_cache.get(c_key, [])
                                for cat in categories:
                                    meta = cat.get("metadata", {})
                                    custom_ids = force_list(meta.get("customDefinedBotIds", []))
                                    for bid in custom_ids:
                                        bot_detail = custom_bots_cache.get((str(config_id), str(prod_version), str(bid)))
                                        if bot_detail:
                                            conditions = force_list(bot_detail.get("conditions", []))
                                            for cond in conditions:
                                                if str(cond.get("type")).lower() == "networklistcondition":
                                                    vals = force_list(cond.get("value", []))
                                                    if list_id in vals or any(list_id in str(v) for v in vals):
                                                        matching_targets.append(bot_detail.get("botName", bid))

                            # --- LEG B: RATE POLICY CONDITIONS LOOKUP ---
                            elif raw_module == "RATE_POLICIES" and config_id and prod_version != "N/A":
                                rate_policies = rate_policies_cache.get(c_key, [])
                                for rp in rate_policies:
                                    match_options = force_list(rp.get("additionalMatchOptions", []))
                                    for option in match_options:
                                        if str(option.get("type")).lower() == "networklistcondition":
                                            vals = force_list(option.get("values", []))
                                            if list_id in vals or any(list_id in str(v) for v in vals):
                                                matching_targets.append(rp.get("name", str(rp.get("id"))))

                            # --- DYNAMIC TEXT CUSTOM MAPPING LABELS ---
                            display_module = raw_module
                            if str(raw_module).upper() == "NETWORK_FIREWALL":
                                display_module = "IP/GEO Firewall"
                            elif raw_module == "HEADER_MANAGEMENT_CONFIG_LEVEL":
                                display_module = "Pragma header configuration settings."
                            elif raw_module == "HEADER_MANAGEMENT_POLICY_LEVEL":
                                display_module = "Pragma header policy settings."

                            module_target_str = ", ".join(matching_targets) if matching_targets else "General Module Rule"
                            if raw_module in ["CUSTOM_BOT_CATEGORIES", "RATE_POLICIES"] and not matching_targets:
                                module_target_str = "Indirect General Assignment"

                            local_rows.append({
                                "List Name": list_name,
                                "List ID": list_id,
                                "Config Name": config_name,
                                "Policy ID": policy_id,
                                "Policy Name": policy_name,
                                "Protection Module": display_module,
                                "Active Version": prod_version,
                                "Specific Module Rule Target": module_target_str
                            })
                    else:
                        local_rows.append({
                            "List Name": list_name,
                            "List ID": list_id,
                            "Config Name": config_name,
                            "Policy ID": policy_id,
                            "Policy Name": policy_name,
                            "Protection Module": "General Deployment",
                            "Active Version": prod_version,
                            "Specific Module Rule Target": "N/A"
                        })
            return local_rows

        with ThreadPoolExecutor(max_workers=10) as master_executor:
            for t in master_executor._threads:
                add_script_run_ctx(t, ctx)
            nested_results = list(master_executor.map(core_matrix_worker, client_lists))

        flattened_rows = [row for sublist in nested_results for row in sublist]

        update_logs("✨ Data cross-reference processing successfully completed!")
        status_text.empty()
        log_area.empty()
        
        st.session_state.master_cl_df = pd.DataFrame(flattened_rows)
        st.rerun()

# --- RENDER DATA MATRIX ---
if "master_cl_df" in st.session_state:
    df = st.session_state.master_cl_df
    
    st.metric("Total Active Policy Maps Found", len(df))
    st.divider()

    table_search = st.text_input("🔍 Filter Active Table Across Any Column", placeholder="Search config, policy name, rate rule name, custom bot name...")
    display_df = df.copy()

    if table_search:
        mask = display_df.apply(lambda row: row.astype(str).str.contains(table_search, case=False).any(), axis=1)
        display_df = display_df[mask]
        st.caption(f"Showing {len(display_df)} matching rows for '{table_search}'")

    column_ui_cfg = {
        "List ID": st.column_config.TextColumn("List ID"),
        "Policy ID": st.column_config.TextColumn("Policy ID"),
        "Active Version": st.column_config.TextColumn("Active Version"),
        "Specific Module Rule Target": st.column_config.TextColumn("Specific Module Rule Target", width="large")
    }

    st.dataframe(display_df, use_container_width=True, hide_index=True, column_config=column_ui_cfg)

    csv_cl = display_df.to_csv(index=False).encode('utf-8')
    st.download_button(
        label="📥 Export Flat Mapping Inventory as CSV",
        data=csv_cl,
        file_name=f"clmatch_matrix_{display_account.lower().replace(' ', '_')}.csv",
        mime="text/csv",
        use_container_width=True
    )