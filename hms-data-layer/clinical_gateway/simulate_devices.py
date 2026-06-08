import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

import django
import requests

BASE_URL = "http://127.0.0.1:8000"
TEST_PASSWORD = "HospitalSecure2026!"


class TerminalDisplay:
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    RESET = "\033[0m"

    @classmethod
    def banner(cls, message):
        line = "=" * 72
        print(f"\n{cls.BOLD}{cls.CYAN}{line}{cls.RESET}")
        print(f"{cls.BOLD}{cls.WHITE}  {message}{cls.RESET}")
        print(f"{cls.BOLD}{cls.CYAN}{line}{cls.RESET}")

    @classmethod
    def worker_header(cls, worker_name):
        print(
            f"\n{cls.BOLD}{cls.MAGENTA}>>> WORKER ONLINE: {worker_name}{cls.RESET}"
        )

    @classmethod
    def outbound(cls, method, url, payload=None):
        print(f"{cls.BOLD}{cls.YELLOW}  [OUTBOUND] {method} {url}{cls.RESET}")
        if payload is not None:
            formatted_payload = json.dumps(payload, indent=2)
            print(f"{cls.DIM}{cls.YELLOW}  Payload:{cls.RESET}")
            for line in formatted_payload.splitlines():
                print(f"{cls.YELLOW}    {line}{cls.RESET}")

    @classmethod
    def inbound(cls, status_code, body_text):
        if status_code in (200, 201):
            color = cls.GREEN
            label = "SUCCESS"
        elif status_code == 403:
            color = cls.RED
            label = "BLOCKED"
        else:
            color = cls.RED
            label = "ERROR"

        print(
            f"{cls.BOLD}{color}  [INBOUND] HTTP {status_code} {label}{cls.RESET}"
        )
        try:
            parsed_body = json.loads(body_text)
            formatted_body = json.dumps(parsed_body, indent=2)
        except json.JSONDecodeError:
            formatted_body = body_text[:500]

        print(f"{cls.DIM}{color}  Response:{cls.RESET}")
        for line in formatted_body.splitlines():
            print(f"{color}    {line}{cls.RESET}")

    @classmethod
    def verdict(cls, message, blocked=False):
        if blocked:
            print(f"{cls.BOLD}{cls.RED}  *** SECURITY VERDICT: {message} ***{cls.RESET}")
        else:
            print(f"{cls.BOLD}{cls.GREEN}  *** SECURITY VERDICT: {message} ***{cls.RESET}")

    @classmethod
    def complete(cls, worker_name):
        print(
            f"{cls.BOLD}{cls.BLUE}<<< WORKER COMPLETE: {worker_name}{cls.RESET}\n"
        )


def configure_django():
    project_root = os.path.dirname(os.path.abspath(__file__))
    if project_root not in sys.path:
        sys.path.insert(0, project_root)
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "clinical_gateway.settings")
    django.setup()


def bootstrap_hospital_identity_matrix():
    from access_control.models import ClinicalDocument, CustomUser

    user_definitions = [
        {
            "username": "Dr_Verma",
            "hospital_role": "CLINICIAN",
            "is_approved_by_admin": True,
        },
        {
            "username": "Tech_Sam",
            "hospital_role": "TECHNICIAN",
            "is_approved_by_admin": True,
        },
        {
            "username": "Unapproved_User",
            "hospital_role": "ADMIN_STAFF",
            "is_approved_by_admin": False,
        },
        {
            "username": "Admin_Pharma",
            "hospital_role": "ADMIN_STAFF",
            "is_approved_by_admin": True,
        },
    ]

    for definition in user_definitions:
        user, created = CustomUser.objects.get_or_create(
            username=definition["username"],
            defaults={
                "hospital_role": definition["hospital_role"],
                "is_approved_by_admin": definition["is_approved_by_admin"],
            },
        )
        if created:
            user.set_password(TEST_PASSWORD)
            user.save()
        else:
            user.hospital_role = definition["hospital_role"]
            user.is_approved_by_admin = definition["is_approved_by_admin"]
            user.set_password(TEST_PASSWORD)
            user.save()

    pharma_user = CustomUser.objects.get(username="Admin_Pharma")
    clinician_user = CustomUser.objects.get(username="Dr_Verma")

    medicine_stock_document, created = ClinicalDocument.objects.get_or_create(
        title="Central Pharmacy Inventory Ledger",
        document_type="MEDICINE_STOCK",
        defaults={
            "uploaded_by": pharma_user,
            "required_access_level": "ADMIN_STAFF",
        },
    )
    if created:
        medicine_stock_document.set_plaintext_payload(
            "Amoxicillin 500mg: 420 units | Insulin Glargine: 88 vials"
        )
        medicine_stock_document.save()

    patient_record_document, created = ClinicalDocument.objects.get_or_create(
        title="Restricted Patient Chart Archive",
        document_type="PATIENT_RECORD",
        defaults={
            "uploaded_by": clinician_user,
            "required_access_level": "CLINICIAN",
        },
    )
    if created:
        patient_record_document.set_plaintext_payload(
            "Patient ID HX-20491: post-operative recovery notes, restricted."
        )
        patient_record_document.save()

    return {
        "medicine_stock_document_id": medicine_stock_document.pk,
        "patient_record_document_id": patient_record_document.pk,
    }


def acquire_auth_token(username):
    login_url = f"{BASE_URL}/api/auth/token/"
    login_payload = {"username": username, "password": TEST_PASSWORD}
    response = requests.post(login_url, json=login_payload, timeout=30)
    return response


def authorized_headers(token):
    return {
        "Authorization": f"Token {token}",
        "Content-Type": "application/json",
    }


def run_clinician_terminal(reference_documents):
    terminal_name = "Worker 1 (Dr_Verma - CLINICIAN)"
    TerminalDisplay.worker_header(terminal_name)

    login_url = f"{BASE_URL}/api/auth/token/"
    login_payload = {"username": "Dr_Verma", "password": TEST_PASSWORD}
    TerminalDisplay.outbound("POST", login_url, login_payload)
    login_response = acquire_auth_token("Dr_Verma")
    TerminalDisplay.inbound(login_response.status_code, login_response.text)

    if login_response.status_code != 200:
        TerminalDisplay.verdict("Clinician login failed.", blocked=True)
        TerminalDisplay.complete(terminal_name)
        return terminal_name

    token = login_response.json()["token"]
    headers = authorized_headers(token)
    TerminalDisplay.verdict("Clinician authenticated and token issued.")

    upload_url = f"{BASE_URL}/api/documents/"
    upload_payload = {
        "title": "Dr Verma Confidential Chart",
        "document_type": "PATIENT_RECORD",
        "content": "Patient vitals stable. Continue cardiac monitoring every 4 hours.",
    }
    TerminalDisplay.outbound("POST", upload_url, upload_payload)
    upload_response = requests.post(
        upload_url,
        headers=headers,
        json=upload_payload,
        timeout=30,
    )
    TerminalDisplay.inbound(upload_response.status_code, upload_response.text)

    if upload_response.status_code == 201:
        TerminalDisplay.verdict("Encrypted patient chart uploaded successfully.")
    else:
        TerminalDisplay.verdict("Patient chart upload failed.", blocked=True)

    boundary_url = (
        f"{BASE_URL}/api/documents/"
        f"{reference_documents['medicine_stock_document_id']}/"
    )
    TerminalDisplay.outbound("GET", boundary_url)
    boundary_response = requests.get(boundary_url, headers=headers, timeout=30)
    TerminalDisplay.inbound(boundary_response.status_code, boundary_response.text)

    if boundary_response.status_code == 403:
        TerminalDisplay.verdict(
            "Medicine stock access correctly BLOCKED for clinician role.",
            blocked=True,
        )
    else:
        TerminalDisplay.verdict(
            "Medicine stock boundary check did not block as expected.",
            blocked=True,
        )

    TerminalDisplay.complete(terminal_name)
    return terminal_name


def run_technician_terminal(reference_documents):
    terminal_name = "Worker 2 (Tech_Sam - TECHNICIAN)"
    TerminalDisplay.worker_header(terminal_name)

    login_url = f"{BASE_URL}/api/auth/token/"
    login_payload = {"username": "Tech_Sam", "password": TEST_PASSWORD}
    TerminalDisplay.outbound("POST", login_url, login_payload)
    login_response = acquire_auth_token("Tech_Sam")
    TerminalDisplay.inbound(login_response.status_code, login_response.text)

    if login_response.status_code != 200:
        TerminalDisplay.verdict("Technician login failed.", blocked=True)
        TerminalDisplay.complete(terminal_name)
        return terminal_name

    token = login_response.json()["token"]
    headers = authorized_headers(token)
    TerminalDisplay.verdict("Technician authenticated and token issued.")

    upload_url = f"{BASE_URL}/api/documents/"
    upload_payload = {
        "title": "Tech Sam Diagnostic Output",
        "document_type": "LAB_REPORT",
        "content": "CBC results: WBC 7.2 K/uL, Hemoglobin 14.1 g/dL, within normal range.",
    }
    TerminalDisplay.outbound("POST", upload_url, upload_payload)
    upload_response = requests.post(
        upload_url,
        headers=headers,
        json=upload_payload,
        timeout=30,
    )
    TerminalDisplay.inbound(upload_response.status_code, upload_response.text)

    if upload_response.status_code == 201:
        TerminalDisplay.verdict("Encrypted lab diagnostic uploaded successfully.")
    else:
        TerminalDisplay.verdict("Lab diagnostic upload failed.", blocked=True)

    list_url = f"{BASE_URL}/api/documents/"
    TerminalDisplay.outbound("GET", list_url)
    lab_list_response = requests.get(list_url, headers=headers, timeout=30)
    TerminalDisplay.inbound(lab_list_response.status_code, lab_list_response.text)

    if lab_list_response.status_code == 200:
        TerminalDisplay.verdict("Authorized lab report listing returned successfully.")
    else:
        TerminalDisplay.verdict("Lab report listing failed.", blocked=True)

    boundary_url = (
        f"{BASE_URL}/api/documents/"
        f"{reference_documents['patient_record_document_id']}/"
    )
    TerminalDisplay.outbound("GET", boundary_url)
    patient_boundary_response = requests.get(
        boundary_url,
        headers=headers,
        timeout=30,
    )
    TerminalDisplay.inbound(
        patient_boundary_response.status_code,
        patient_boundary_response.text,
    )

    if patient_boundary_response.status_code == 403:
        TerminalDisplay.verdict(
            "Patient record access correctly BLOCKED for technician role.",
            blocked=True,
        )
    else:
        TerminalDisplay.verdict(
            "Patient record boundary check did not block as expected.",
            blocked=True,
        )

    TerminalDisplay.complete(terminal_name)
    return terminal_name


def run_unapproved_terminal():
    terminal_name = "Worker 3 (Unapproved_User)"
    TerminalDisplay.worker_header(terminal_name)

    login_url = f"{BASE_URL}/api/auth/token/"
    login_payload = {"username": "Unapproved_User", "password": TEST_PASSWORD}
    TerminalDisplay.outbound("POST", login_url, login_payload)
    login_response = acquire_auth_token("Unapproved_User")
    TerminalDisplay.inbound(login_response.status_code, login_response.text)

    if login_response.status_code == 403:
        response_payload = login_response.json()
        rejection_message = response_payload.get("detail", "No detail provided.")
        TerminalDisplay.verdict(
            f"Administrative login gate BLOCKED unapproved user: {rejection_message}",
            blocked=True,
        )
    else:
        TerminalDisplay.verdict(
            "Unapproved user was not blocked at login gate.",
            blocked=True,
        )

    TerminalDisplay.complete(terminal_name)
    return terminal_name


def main():
    configure_django()
    reference_documents = bootstrap_hospital_identity_matrix()

    TerminalDisplay.banner(
        "HMS-DATA-LAYER CONCURRENT HARDWARE TERMINAL EMULATOR (3 WORKERS)"
    )
    print(
        f"{TerminalDisplay.BOLD}{TerminalDisplay.WHITE}"
        f"Target Gateway: {BASE_URL}{TerminalDisplay.RESET}"
    )

    worker_jobs = [
        lambda: run_clinician_terminal(reference_documents),
        lambda: run_technician_terminal(reference_documents),
        run_unapproved_terminal,
    ]

    with ThreadPoolExecutor(max_workers=3) as executor:
        future_to_worker = {
            executor.submit(worker_job): index
            for index, worker_job in enumerate(worker_jobs, start=1)
        }
        for future in as_completed(future_to_worker):
            worker_index = future_to_worker[future]
            completed_terminal = future.result()
            print(
                f"{TerminalDisplay.BOLD}{TerminalDisplay.GREEN}"
                f"Thread {worker_index} finished: {completed_terminal}"
                f"{TerminalDisplay.RESET}"
            )

    TerminalDisplay.banner("ALL TERMINAL EMULATIONS COMPLETE")


if __name__ == "__main__":
    main()
