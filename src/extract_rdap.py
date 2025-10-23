import requests
import json

def extract_rdap(domain):
    url = f"https://rdap.org/domain/{domain}"
    response = requests.get(url)
    if response.status_code == 200:
        data = response.json()
        with open("raw_rdap.json", "w") as f:
            json.dump(data, f, indent=4)
        print("✅ Data extracted successfully!")
        return data
    else:
        print("❌ Failed:", response.status_code)
        return None

data = extract_rdap("example.com")
