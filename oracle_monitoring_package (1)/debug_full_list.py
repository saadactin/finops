import json
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

auth_url = "https://assetapi.actinsights.in:8443/api/auth/login"
auth_data = {"username": "actinsub@actin.co.in", "password": "Bx6!h6Sxd"}
resp = requests.post(auth_url, data=auth_data, verify=False)
token = resp.json()['access_token']

agents_url = "https://assetapi.actinsights.in:8443/api/agents/"
resp = requests.get(agents_url, headers={"Authorization": f"Bearer {token}"}, verify=False)
data = resp.json()

first_key = list(data.keys())[0]
agent = data[first_key]

print(f"Agent: {first_key}")
print("Keys:", list(agent.keys()))
if 'system_info' in agent:
    print("system_info keys:", list(agent['system_info'].keys()))
if 'device_inventory' in agent:
    print("device_inventory keys:", list(agent['device_inventory'].keys()))

# Print a bit of hardware or software if present
print("hardware:", agent.get('hardware', 'MISSING'))
print("software type:", type(agent.get('software')))
if isinstance(agent.get('software'), list):
    print("software count:", len(agent['software']))
