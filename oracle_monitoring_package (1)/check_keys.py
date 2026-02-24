import json
try:
    with open('agent_detail.json', 'r') as f:
        data = json.load(f)
    print("Top level keys:", list(data.keys()))
    if 'system_info' in data:
        print("system_info keys:", list(data['system_info'].keys()))
    if 'device_inventory' in data:
        print("device_inventory keys:", list(data['device_inventory'].keys()))
    if 'hardware' in data:
        print("hardware keys:", list(data['hardware'].keys()))
    else:
        print("Key 'hardware' NOT found at top level")
    
    # Check for keys used in template
    print("agent_version:", data.get('agent_version', 'MISSING'))
    print("hostname:", data.get('hostname', 'MISSING'))
    print("ip:", data.get('ip', 'MISSING'))
    print("os:", data.get('os', 'MISSING'))
    
except Exception as e:
    print("Error:", str(e))
