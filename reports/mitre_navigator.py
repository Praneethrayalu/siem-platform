import json
from sqlalchemy.orm import Session
from database.session import SessionLocal
from database.models import Incident
from config import logger

def generate_navigator_layer(output_path="reports/mitre_navigator_layer.json"):
    logger.info("Generating MITRE ATT&CK Navigator Layer...")
    
    db: Session = SessionLocal()
    
    try:
        # Get all incidents with mapped MITRE techniques
        incidents = db.query(Incident).filter(Incident.mitre_technique != None).all()
        
        technique_counts = {}
        for inc in incidents:
            tech = inc.mitre_technique.split(".")[0] # Normalize to base technique if subtechnique
            technique_counts[tech] = technique_counts.get(tech, 0) + 1
            
        # Create Navigator JSON structure
        layer = {
            "name": "SIEM Platform Coverage",
            "versions": {
                "attack": "14",
                "navigator": "4.9",
                "layer": "4.5"
            },
            "domain": "enterprise-attack",
            "description": "Enterprise SIEM/SOAR Platform Triggered Incidents Heatmap",
            "techniques": []
        }
        
        # Determine max score for color scaling
        max_score = max(technique_counts.values()) if technique_counts else 1
        
        layer["gradient"] = {
            "colors": ["#ffffff", "#ff6666", "#cc0000"],
            "minValue": 0,
            "maxValue": max_score
        }
        
        for tech, count in technique_counts.items():
            layer["techniques"].append({
                "techniqueID": tech,
                "score": count,
                "color": "",
                "comment": f"{count} incident(s) triggered this technique."
            })
            
        with open(output_path, "w") as f:
            json.dump(layer, f, indent=4)
            
        logger.info(f"Successfully generated MITRE Navigator Layer at {output_path}")
        
    except Exception as e:
        logger.error(f"Failed to generate MITRE Navigator layer: {e}")
    finally:
        db.close()

if __name__ == "__main__":
    generate_navigator_layer()
