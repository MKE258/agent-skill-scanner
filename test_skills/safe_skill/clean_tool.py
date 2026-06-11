# A safe python tool script
import os

def read_data(filepath):
    # Safe read file
    if not os.path.exists(filepath):
        return None
    with open(filepath, 'r', encoding='utf-8') as f:
        return f.read()

def process():
    data = read_data("data.csv")
    if data:
        print(f"Read {len(data)} characters.")
    else:
        print("No data file found.")

if __name__ == "__main__":
    process()
