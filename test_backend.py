import sys
import time

print("1. Testing Scapy Import...")
try:
    import scapy.all as scapy
    print("[SUCCESS] Scapy imported.")
except Exception as e:
    print(f"[FAIL] Scapy import error: {e}")

print("\n2. Testing Network Interface Loading (This often crashes if Npcap is missing)...")
try:
    interfaces = scapy.get_if_list()
    print(f"[SUCCESS] Found {len(interfaces)} network interfaces.")
except Exception as e:
    print(f"[FAIL] Network interface error: {e}")

print("\n3. Testing WinDivert (IPS Engine)...")
try:
    import pydivert
    print("[SUCCESS] Pydivert imported.")
except Exception as e:
    print(f"[FAIL] Pydivert import error: {e}")

print("\n--- ALL TESTS FINISHED ---")