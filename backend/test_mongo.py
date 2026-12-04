import os
from dotenv import load_dotenv
from pymongo import MongoClient

load_dotenv()

uri = os.getenv("MONGODB_URI")

if not uri:
    raise RuntimeError("MONGODB_URI not found in .env")

client = MongoClient(
    uri,
    serverSelectionTimeoutMS=10000,
    connectTimeoutMS=10000,
)

try:
    print("Connecting to MongoDB...")
    print(client.admin.command("ping"))
    print("MongoDB connection successful!")
except Exception as e:
    print("MongoDB connection failed:")
    print(repr(e))
finally:
    client.close()