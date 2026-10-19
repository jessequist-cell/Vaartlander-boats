import importlib
import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient


class AmigoApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        os.environ["AMIGO_DATA_DIR"] = cls.temp.name
        import app
        cls.module = importlib.reload(app)
        cls.client_context = TestClient(cls.module.app)
        cls.client = cls.client_context.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client_context.__exit__(None, None, None)
        cls.temp.cleanup()

    def test_00_public_setup_can_require_installation_code(self):
        original = self.module.SETUP_TOKEN
        self.module.SETUP_TOKEN = "demo-installatiecode"
        try:
            status = self.client.get("/api/auth/status").json()
            self.assertTrue(status["setup_token_required"])
            denied = self.client.post("/api/auth/setup", json={
                "name": "Onbevoegd", "email": "fout@example.com", "password": "lang-genoeg-wachtwoord"
            })
            self.assertEqual(denied.status_code, 403)
        finally:
            self.module.SETUP_TOKEN = original

    def test_01_setup_login_and_session(self):
        self.assertTrue(self.client.get("/api/auth/status").json()["setup_required"])
        response = self.client.post("/api/auth/setup", json={
            "name": "Test Beheerder",
            "email": "beheer@example.com",
            "password": "een-sterk-testwachtwoord",
        })
        self.assertEqual(response.status_code, 201)
        response = self.client.post("/api/auth/login", json={
            "email": "beheer@example.com",
            "password": "een-sterk-testwachtwoord",
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["role"], "beheerder")
        self.assertEqual(self.client.get("/api/auth/me").status_code, 200)

    def test_02_crud_and_complete_vehicle_dossier(self):
        client = self.client.post("/api/data/clients", json={"name": "Familie Jansen", "email": "jansen@example.com"})
        self.assertEqual(client.status_code, 201)
        client_id = client.json()["id"]
        vehicle = self.client.post("/api/data/vehicles", json={
            "code": "AM-TEST-001", "title": "Amigo Testcamper", "plate": "V-01-TST",
            "status": "In productie", "client_id": client_id, "progress": 35,
        })
        self.assertEqual(vehicle.status_code, 201)
        vehicle_id = vehicle.json()["id"]
        task = self.client.post("/api/data/tasks", json={
            "vehicle_id": vehicle_id, "title": "Interieur monteren", "status": "Open",
            "checklist": [{"text": "Maatvoering gecontroleerd", "done": False}],
        })
        self.assertEqual(task.status_code, 201)
        finance = self.client.post("/api/data/finance", json={
            "vehicle_id": vehicle_id, "kind": "Kosten", "description": "Hefdak", "amount": 325000,
        })
        self.assertEqual(finance.status_code, 201)
        service = self.client.post("/api/data/service_cases", json={
            "vehicle_id": vehicle_id, "title": "Eindcontrole", "status": "Open",
        })
        self.assertEqual(service.status_code, 201)
        note = self.client.post("/api/notes", json={"entity_type": "vehicle", "entity_id": vehicle_id, "body": "Interne testnotitie"})
        self.assertEqual(note.status_code, 201)
        dossier = self.client.get(f"/api/vehicles/{vehicle_id}/dossier")
        self.assertEqual(dossier.status_code, 200)
        body = dossier.json()
        self.assertEqual(body["client_name"], "Familie Jansen")
        self.assertEqual(len(body["tasks"]), 1)
        self.assertEqual(len(body["finance"]), 1)
        self.assertEqual(len(body["service"]), 1)
        self.assertEqual(len(body["notes"]), 1)

    def test_03_upload_search_dashboard_and_audit(self):
        vehicle_id = self.client.get("/api/data/vehicles").json()[0]["id"]
        upload = self.client.post(
            f"/api/vehicles/{vehicle_id}/documents",
            files={"file": ("controle.txt", b"kwaliteitscontrole", "text/plain")},
        )
        self.assertEqual(upload.status_code, 201)
        document_id = upload.json()["id"]
        download = self.client.get(f"/api/documents/{document_id}/download")
        self.assertEqual(download.content, b"kwaliteitscontrole")
        self.assertTrue(self.client.get("/api/search?q=Testcamper").json())
        dashboard = self.client.get("/api/dashboard")
        self.assertEqual(dashboard.status_code, 200)
        self.assertGreaterEqual(dashboard.json()["counts"]["vehicles"], 1)
        audit = self.client.get("/api/audit")
        self.assertEqual(audit.status_code, 200)
        self.assertGreater(len(audit.json()), 3)

    def test_04_role_enforcement(self):
        created = self.client.post("/api/users", json={
            "name": "Alleen Lezen", "email": "lezer@example.com",
            "password": "sterk-lezer-wachtwoord", "role": "lezer",
        })
        self.assertEqual(created.status_code, 201)
        reader = TestClient(self.module.app)
        login = reader.post("/api/auth/login", json={"email": "lezer@example.com", "password": "sterk-lezer-wachtwoord"})
        self.assertEqual(login.status_code, 200)
        self.assertEqual(reader.get("/api/data/vehicles").status_code, 200)
        self.assertEqual(reader.get("/api/data/finance").status_code, 403)
        self.assertEqual(reader.post("/api/data/clients", json={"name": "Niet toegestaan"}).status_code, 403)
        self.assertEqual(reader.get("/api/audit").status_code, 403)


if __name__ == "__main__":
    unittest.main()
