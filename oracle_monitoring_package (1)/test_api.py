
import requests
import urllib3
import json

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

EXTERNAL_API_BASE = "https://assetapi.actinsights.in:8443/api"
EXTERNAL_AUTH_API = ('actfrtadmin', 'Bx6!h6Sxd')
EXTERNAL_AUTH_DOCS = ('actinsub@actin.co.in', 'Bx6!h6Sxd')

def test_auth(auth, label):
    api_url = f"{EXTERNAL_API_BASE}/agents/"
    print(f"Testing {label} with credentials: {auth[0]}")
    try:
        response = requests.get(api_url, auth=auth, timeout=15, verify=False)
        print(f"Status Code: {response.status_code}")
        if response.status_code == 200:
            print("Success!")
            # print(response.text[:200])
        else:
            print(f"Failed: {response.text}")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    test_auth(EXTERNAL_AUTH_API, "EXTERNAL_AUTH_API")
    print("-" * 20)
    test_auth(EXTERNAL_AUTH_DOCS, "EXTERNAL_AUTH_DOCS")
