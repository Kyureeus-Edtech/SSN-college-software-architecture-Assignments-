import json
import pandas as pd

def transform_rdap(raw_data):
    try:
        domain_name = raw_data.get("ldhName")
        handle = raw_data.get("handle")
        creation_date = raw_data.get("events", [{}])[0].get("eventDate")
        registrar = raw_data.get("registrar", {}).get("name", "Unknown")
        statuses = ", ".join(raw_data.get("status", []))

        df = pd.DataFrame([{
            "Domain": domain_name,
            "Handle": handle,
            "Registrar": registrar,
            "Created_On": creation_date,
            "Status": statuses
        }])
        df.to_csv("cleaned_rdap.csv", index=False)
        print("✅ Data transformed and saved as CSV")
        return df
    except Exception as e:
        print("⚠️ Error:", e)
        return None

with open("raw_rdap.json") as f:
    raw_data = json.load(f)

transform_rdap(raw_data)
