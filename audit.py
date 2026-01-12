import json
from datetime import datetime

# Define what permissions each role is allowed to have
ROLE_POLICIES = {
    "admin": ["read", "write", "delete", "manage_users"],
    "engineer": ["read", "write"],
    "intern": ["read"]
}

def load_users():
    with open("users.json", "r") as file:
        data = json.load(file)
    return data["users"]

def audit_users(users):
    findings = []

    for user in users:
        role = user["role"]
        assigned_permissions = user["permissions"]
        allowed_permissions = ROLE_POLICIES.get(role, [])

        extra_permissions = []

        for perm in assigned_permissions:
            if perm not in allowed_permissions:
                extra_permissions.append(perm)

        if extra_permissions:
            severity = "MEDIUM"
            if role == "intern":
                severity = "HIGH"

            findings.append({
                "username": user["username"],
                "role": role,
                "extra_permissions": extra_permissions,
                "severity": severity
            })

    return findings

def write_report(findings):
    with open("audit_report.txt", "w") as report:
        report.write("IAM Permission Audit Report\n")
        report.write(f"Generated: {datetime.now()}\n")
        report.write("-" * 40 + "\n\n")

        for item in findings:
            report.write(f"User: {item['username']}\n")
            report.write(f"Role: {item['role']}\n")
            report.write(f"Severity: {item['severity']}\n")
            report.write(f"Extra Permissions: {item['extra_permissions']}\n")
            report.write("-" * 40 + "\n")

def main():
    users = load_users()
    findings = audit_users(users)

    if findings:
        write_report(findings)
        print("Security issues found. See audit_report.txt")
    else:
        print("No security issues found.")

if __name__ == "__main__":
    main()
