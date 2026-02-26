import requests

API_URL = "http://localhost:8000/api/v1"

def test_add_employee():
    # Login
    res = requests.post(f"{API_URL}/auth/token", data={"username": "admin", "password": "admin"})
    if res.status_code != 200:
        print(f"Login failed: {res.status_code} {res.text}")
        return
    
    token = res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    
    # Add employee
    emp_data = {
        "id": "EMP-007",
        "name": "James Bond",
        "email": "007@mi6.gov.uk",
        "public_key": "WIF7kWQebKaCx1dvSWHMDMl79twMc3iyNuKKsHMVYwE=",
        "role": "Analyst"
    }
    
    print(f"Adding employee {emp_data['id']}...")
    res = requests.post(f"{API_URL}/employees", json=emp_data, headers=headers)
    print(f"Response: {res.status_code} {res.text}")

if __name__ == "__main__":
    test_add_employee()
