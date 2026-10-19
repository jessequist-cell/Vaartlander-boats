# Amigo Bedrijfs-OS

Een centrale bedrijfsapp voor voertuigbeheer, verkoop, planning, werkplaats,
financiën, documenten, service en intranet.

## Wat zit erin?

- Een uitgebreid centraal voertuigdossier met stamgegevens, commerciële data,
  planning, kosten en opbrengsten, documenten, service en volledige historie.
- Dashboard/dagstart, intranetberichten, teamagenda en een centraal zoekscherm.
- Klantenbeheer, werkplaats- en servicemeldingen, kanbanplanning en kennisbank.
- Gebruikersbeheer met rollen voor beheer, management, verkoop, werkplaats,
  administratie en alleen-lezen toegang.
- Veilige eerste installatie, gehashte wachtwoorden, sessies, inlogbeveiliging,
  uploadcontrole en een auditlog van belangrijke wijzigingen.

## Starten

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 8000
```

Open daarna `http://127.0.0.1:8000`. Bij de eerste start maakt de beheerder via
het installatiescherm het eerste account aan. Er staat geen standaardwachtwoord
in de broncode.

De SQLite-database en uploads staan in `data/` en worden niet door Git gevolgd.
Maak voor productie automatische back-ups van deze map en zet TLS voor de app.

## Productiegebruik

Draai de app achter een HTTPS-reverse-proxy en stel dan
`AMIGO_SECURE_COOKIE=1` in. Geef alleen beheerders toegang tot de server en maak
dagelijks een consistente back-up van de volledige datamap. Test periodiek of
die back-up ook teruggezet kan worden.

SQLite is een goede basis voor één vestiging en een klein tot middelgroot team.
Bij veel gelijktijdige gebruikers, meerdere vestigingen of zware koppelingen is
PostgreSQL de logische volgende stap. E-mail, boekhouding, RDW en agenda's zijn
bewust nog geen externe koppelingen: daarvoor zijn accounts, API-sleutels en
een keuze van leveranciers nodig.

## Tijdelijke online demo via Render

Het bestand `render.yaml` bevat een demo-opzet voor Render. Koppel daar deze
GitHub-repository, kies de Blueprint en vul bij `AMIGO_SETUP_TOKEN` een geheime
installatiecode in. Diezelfde code vul je eenmaal in op het eerste scherm van
de app.

De gratis demo gebruikt tijdelijke opslag. Render kan de service laten slapen
en databasegegevens of uploads kunnen bij een herbouw of herstart verdwijnen.
Gebruik deze variant daarom niet voor echte klant- of bedrijfsgegevens. Voor
productie is blijvende opslag of PostgreSQL vereist.

## Configuratie

- `AMIGO_DATA_DIR`: alternatieve map voor database en uploads.
- `AMIGO_SESSION_HOURS`: sessieduur, standaard 12 uur.
- `AMIGO_SECURE_COOKIE=1`: verstuur sessiecookies uitsluitend via HTTPS.
- `AMIGO_MAX_UPLOAD_MB`: uploadlimiet per bestand, standaard 15 MB.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

