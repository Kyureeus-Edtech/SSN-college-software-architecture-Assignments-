import sqlite3
import pandas as pd

def load_to_sqlite(csv_file):
    df = pd.read_csv(csv_file)
    conn = sqlite3.connect("rdap_data.db")
    df.to_sql("rdap_info", conn, if_exists="replace", index=False)
    conn.close()
    print("✅ Data loaded into SQLite database successfully")

load_to_sqlite("cleaned_rdap.csv")
