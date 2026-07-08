import os
import yaml
import json
from pathlib import Path
from config import logger

# For a production pipeline, you would use:
# from sigma.collection import SigmaCollection
# from sigma.backends.splunk import SplunkBackend
# from sigma.backends.elasticsearch import LuceneBackend
# Since backend APIs change frequently, this compiler provides a structural framework
# that simulates the Detection-as-Code pipeline.

SIGMA_RULES_DIR = Path("detections/sigma_rules")
OUTPUT_DIR = Path("detections/generated")

def compile_rules():
    logger.info("Starting Sigma Rule Compilation Pipeline...")
    
    OUTPUT_DIR.joinpath("splunk").mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.joinpath("elastic").mkdir(parents=True, exist_ok=True)
    
    for root, _, files in os.walk(SIGMA_RULES_DIR):
        for file in files:
            if file.endswith(".yml") or file.endswith(".yaml"):
                rule_path = Path(root) / file
                with open(rule_path, "r") as f:
                    try:
                        rule = yaml.safe_load(f)
                    except Exception as e:
                        logger.error(f"Failed to parse {file}: {e}")
                        continue
                
                # Simulated Compilation (In reality, use SplunkBackend().convert(rule))
                title = rule.get("title", "Unknown Rule")
                
                # Splunk SPL Mock Compilation
                spl_query = f'`windows_logs` | search "{title}"'
                spl_output_path = OUTPUT_DIR / "splunk" / f"{file.replace('.yml', '.spl')}"
                with open(spl_output_path, "w") as out:
                    out.write(spl_query)
                    
                # Elastic KQL Mock Compilation
                kql_query = f'event.category: "process" AND message: "*{title}*"'
                kql_output_path = OUTPUT_DIR / "elastic" / f"{file.replace('.yml', '.kql')}"
                with open(kql_output_path, "w") as out:
                    out.write(kql_query)
                    
                logger.info(f"Compiled: {title} -> SPL & KQL")

if __name__ == "__main__":
    compile_rules()
