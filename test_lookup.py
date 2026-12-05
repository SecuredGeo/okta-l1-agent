"""Smoke test: authenticate to Okta and look up users. Read-only."""
import sys

from okta_client import OktaClient, OktaError


def main():
    query = sys.argv[1] if len(sys.argv) > 1 else "test"
    try:
        client = OktaClient()
        print("Requesting token...")
        client._get_token()
        print("Token OK.\n")
        users = client.find_users(query)
    except OktaError as e:
        print(f"ERROR: {e}")
        sys.exit(1)

    if not users:
        print(f"No users matched '{query}'.")
        print("If you know the user exists, the app's admin role is probably")
        print("missing (Okta returns an empty list instead of an error).")
        return
    for u in users:
        print(f"{u['login']:35} {u['status']:12} {u['first_name']} {u['last_name']}")


if __name__ == "__main__":
    main()
