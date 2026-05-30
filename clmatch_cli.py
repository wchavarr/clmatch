#!/usr/bin/env python3
import os
import re
import sys
import time
import csv
import argparse
import requests
from akamai.edgegrid import EdgeGridAuth
from configparser import ConfigParser
from urllib.parse import urljoin
from concurrent.futures import ThreadPoolExecutor

VERSION = "1.0-CLI"

# --- TERMINAL COLOR CODES ---
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BLUE = "\033[94m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

def log_info(msg): print(f"[{BLUE}INFO{RESET}] {msg}")
def log_success(msg): print(f"[{GREEN}SUCCESS{RESET}] {msg}")
def log_warn(msg): print(f"[{YELLOW}WARN{RESET}] {msg}")
def log_error(msg): print(f"[{RED}ERROR{RESET}] {msg}")

# --- HELPER: GET HOST FROM EDGERC ---
def get_host_from_edgerc(section_name):
    try:
        config = ConfigParser()
        config.read(os.path.expanduser("~/.edgerc"))
        return config.get(section_name, 'host').strip()
    except Exception as e:
        log_error(f"Failed to read host from section [{section_name}]: {e}")
        sys.exit(1)

# --- CORE FETCH ENGINE ---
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
                wait_time = 25
                try:
                    match = re.search(r'after: (\d+)', response.json().get("detail", ""))
                    if match: wait_time = int(match.group(1)) + 3
                except: pass
                log_warn(f"API Rate Limit hit. Pausing for {wait_time}s...")
                time.sleep(wait_time)
                continue
            return response.json() if response.status_code == 200 else None
        except Exception:
            return None
    return None

def force_list(data):
    if isinstance(data, list): return data
    if isinstance(data, dict):
        for key in ['content', 'usage', 'protections', 'categories', 'customDefinedBotIds', 'conditions', 'value', 'ratePolicies', 'additionalMatchOptions', 'values']:
            if key in data and isinstance(data[key], list): return data[key]
    return []

# --- EXTRACT SWITCH KEY LOGIC ---
def find_account_switch_key(search_query, section):
    log_info(f"Searching for account switch key matching '{search_query}'...")
    path = f"/identity-management/v3/api-clients/self/account-switch-keys?search={search_query}"
    data = fetch_akamai_data_worker(path, "", section)
    if not data:
        log_error("No accounts found matching that query.")
        sys.exit(1)
        
    results = force_list(data)
    print(f"\n{BOLD}{CYAN}=== MATCHES FOUND ==={RESET}")
    for idx, item in enumerate(results):
        print(f"[{idx}] {BOLD}{item.get('accountName')}{RESET} -> {GREEN}{item.get('accountSwitchKey')}{RESET}")
    
    print(f"{CYAN}====================={RESET}\n")
    if len(results) == 1:
        return results[0].get('accountSwitchKey')
        
    selection = input(f"Select account index [0-{len(results)-1}]: ").strip()
    try:
        return results[int(selection)].get('accountSwitchKey')
    except:
        log_error("Invalid selection.")
        sys.exit(1)

# --- MAIN ENGINE CONTROL ---
def main():
    parser = argparse.ArgumentParser(description="clmatch CLI - Akamai Client List Cross-Reference Engine")
    parser.add_argument("-s", "--section", default="default", help="The .edgerc profile section to use (Default: 'default')")
    parser.add_argument("-k", "--key", default="", help="Optional explicit Account Switch Key")
    parser.add_argument("-f", "--find", default="", help="Search string to automatically find and select an Account Switch Key")
    parser.add_argument("-o", "--output", default="clmatch_output.csv", help="CSV filename path to save results (Default: clmatch_output.csv)")
    
    args = parser.parse_args()
    switch_key = args.key
    
    if args.find:
        switch_key = find_account_switch_key(args.find, args.section)
        log_success(f"Locked account context to switch key: {switch_key}")

    log_info(f"Initializing clmatch engine version {VERSION}")
    log_info(f"Targeting profile section: [{args.section}]")
    log_info(f"Using Switch Key Context: {switch_key if switch_key else 'Primary Direct Account'}")

    # Step 1: Gather raw client lists
    log_info("Fetching baseline Client Lists payload...")
    raw_lists = fetch_akamai_data_worker("/client-list/v1/lists", switch_key, args.section)
    client_lists = force_list(raw_lists)

    if not client_lists:
        log_warn("No Client Lists discovered under this profile footprint context.")
        sys.exit(0)

    bot_categories_cache = {}  
    custom_bots_cache = {}      
    rate_policies_cache = {}  
    unique_config_versions = {}
    usage_payloads_by_list = {}

    # Step 2: Pre-Scan via multi-threading
    log_info(f"Scanning {len(client_lists)} client lists concurrently to identify context paths...")
    
    def pre_scan_worker(cl_item):
        list_id = cl_item.get("listId")
        usage_data = fetch_akamai_data_worker(f"/client-list/v1/lists/{list_id}/usage", switch_key, args.section)
        return list_id, force_list(usage_data)

    with ThreadPoolExecutor(max_workers=10) as executor:
        pre_scan_results = list(executor.map(pre_scan_worker, client_lists))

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

    # Step 3: Warm up caches
    if unique_config_versions:
        log_info(f"Discovered {len(unique_config_versions)} unique WAF contexts. Pre-fetching rule objects...")
        for (c_id, v_num), c_name in unique_config_versions.items():
            # Pull bots
            cat_path = f"/appsec/v1/configs/{c_id}/versions/{v_num}/custom-bot-categories"
            cat_data = fetch_akamai_data_worker(cat_path, switch_key, args.section)
            categories = force_list(cat_data.get("categories") if cat_data else [])
            bot_categories_cache[(c_id, v_num)] = categories

            all_bot_ids = set()
            for cat in categories:
                custom_ids = force_list(cat.get("metadata", {}).get("customDefinedBotIds", []))
                for bid in custom_ids: all_bot_ids.add(bid)

            if all_bot_ids:
                def fetch_single_bot(bid):
                    bot_path = f"/appsec/v1/configs/{c_id}/versions/{v_num}/custom-defined-bots/{bid}"
                    return bid, fetch_akamai_data_worker(bot_path, switch_key, args.section)
                with ThreadPoolExecutor(max_workers=10) as b_exec:
                    bot_results = list(b_exec.map(fetch_single_bot, all_bot_ids))
                for bid, payload in bot_results:
                    if payload: custom_bots_cache[(str(c_id), str(v_num), str(bid))] = payload

            # Pull rates
            rate_path = f"/appsec/v1/configs/{c_id}/versions/{v_num}/rate-policies"
            rate_data = fetch_akamai_data_worker(rate_path, switch_key, args.section)
            rate_policies_cache[(c_id, v_num)] = force_list(rate_data.get("ratePolicies") if rate_data else [])

    # Step 4: Map Matrix Evaluation Loop
    log_info("Compiling matrix and evaluating active matching parameters...")
    flattened_rows = []

    for cl_item in client_lists:
        list_id = cl_item.get("listId")
        list_name = cl_item.get("name", "Unnamed")
        usage_blocks = usage_payloads_by_list.get(list_id, [])
        
        if not usage_blocks:
            flattened_rows.append([list_name, list_id, "Orphaned / Unused", "N/A", "N/A", "N/A", "N/A", "N/A"])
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
                        
                        if raw_module == "CUSTOM_BOT_CATEGORIES" and config_id and prod_version != "N/A":
                            for cat in bot_categories_cache.get(c_key, []):
                                for bid in force_list(cat.get("metadata", {}).get("customDefinedBotIds", [])):
                                    bot_detail = custom_bots_cache.get((str(config_id), str(prod_version), str(bid)))
                                    if bot_detail:
                                        for cond in force_list(bot_detail.get("conditions", [])):
                                            if str(cond.get("type")).lower() == "networklistcondition":
                                                vals = force_list(cond.get("value", []))
                                                if list_id in vals or any(list_id in str(v) for v in vals):
                                                    matching_targets.append(bot_detail.get("botName", bid))

                        elif raw_module == "RATE_POLICIES" and config_id and prod_version != "N/A":
                            for rp in rate_policies_cache.get(c_key, []):
                                for option in force_list(rp.get("additionalMatchOptions", [])):
                                    if str(option.get("type")).lower() == "networklistcondition":
                                        vals = force_list(option.get("values", []))
                                        if list_id in vals or any(list_id in str(v) for v in vals):
                                            matching_targets.append(rp.get("name", str(rp.get("id"))))

                        display_module = raw_module
                        if str(raw_module).upper() == "NETWORK_FIREWALL": display_module = "IP/GEO Firewall"
                        elif raw_module == "HEADER_MANAGEMENT_CONFIG_LEVEL": display_module = "Pragma header configuration settings."
                        elif raw_module == "HEADER_MANAGEMENT_POLICY_LEVEL": display_module = "Pragma header policy settings."

                        module_target_str = ", ".join(matching_targets) if matching_targets else "General Module Rule"
                        if raw_module in ["CUSTOM_BOT_CATEGORIES", "RATE_POLICIES"] and not matching_targets:
                            module_target_str = "Indirect General Assignment"

                        flattened_rows.append([list_name, list_id, config_name, policy_id, policy_name, display_module, prod_version, module_target_str])
                else:
                    flattened_rows.append([list_name, list_id, config_name, policy_id, policy_name, "General Deployment", prod_version, "N/A"])

    # Step 5: Save report and print terminal view
    headers = ["List Name", "List ID", "Config Name", "Policy ID", "Policy Name", "Protection Module", "Active Version", "Specific Module Rule Target"]
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(flattened_rows)
        
    log_success(f"Analysis saved cleanly as CSV spreadsheet to: {BOLD}{args.output}{RESET}")
    
    # Clean visual summary printout
    print(f"\n{BOLD}{GREEN}=== AUDIT MATRIX INVENTORY SUMMARY ==={RESET}")
    for r in flattened_rows:
        status_color = RED if "Orphaned" in r[2] else GREEN
        print(f"{BOLD}List Name:{RESET} {r[0]} | {BOLD}Status Context:{RESET} {status_color}{r[2]}{RESET} -> Module: {YELLOW}{r[5]}{RESET} ({r[7]})")
    print(f"{BOLD}{GREEN}======================================{RESET}\n")

if __name__ == "__main__":
    main()