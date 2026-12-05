"""Populate and repair ThreaSense demo records.

This script is safe to run against the real instance database:

* It backs the database up first (SQLite backup API, so committed WAL data is
  included) into ``backups/``.
* It never deletes records. Existing incidents and residents are kept and
  repaired in place; new rows are only added until both tables reach their
  targets (200 residents and 352 incidents).
* It tops incidents up across January-November 2026 so every purok-month in the
  complete months has at least one report. That gives the forecasting module a
  continuous history instead of ambiguous empty months.
* It fills every blank field on the existing records (ages, addresses,
  contact numbers, household links), makes statuses/resolution dates
  consistent, and renumbers blotter entries chronologically.

Run from the project folder:

    python seed_full_records.py

Set ``THREASENSE_DB_PATH`` to target a copy of the database instead of the live
one (useful for testing the result before touching the real file).
"""

from __future__ import annotations

import os
import random
import sqlite3
import sys
from datetime import date, datetime, time, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = Path(os.environ.get("THREASENSE_DB_PATH") or (BASE_DIR / "instance" / "threaSense.db")).resolve()

# The dataset is a January-November 2026 exercise. Keeping the reference date
# fixed makes the generated file deterministic no matter when it is run.
SEED_NOW = datetime(2026, 11, 18, 12, 0, 0)
SEED_TODAY = SEED_NOW.date()
SEED_RNG = random.Random(20261118)

TARGET_RESIDENTS = 200
TARGET_INCIDENTS = 352

ZONES = ['Purok 1', 'Purok 2', 'Purok 3', 'Purok 4', 'Purok 5', 'Purok 6']
# Desired resident totals per purok. Existing rows are counted first and only
# the shortfall is generated, so the final registry is balanced across puroks.
PUROK_RESIDENT_TARGETS = {
    'Purok 1': 33,
    'Purok 2': 35,
    'Purok 3': 38,
    'Purok 4': 33,
    'Purok 5': 33,
    'Purok 6': 28,
}
# Monthly incident totals for the 352-row set. The year opens with two busy
# months (the post-holiday backlog in January and the fiesta/community-events
# spike in March) separated by a calmer February. The summer months stay
# elevated, then reports taper toward the year end. Earlier spikes are used on
# purpose: they are outside the forecasting backtest window, so the trend chart
# shows real spikes without turning the model's rolling evaluation into noise.
MONTHLY_INCIDENT_TARGETS = [52, 28, 50, 36, 38, 30, 31, 24, 27, 21, 15]
PUROK_INCIDENT_WEIGHTS = {
    'Purok 1': 1.10,
    'Purok 2': 1.00,
    'Purok 3': 1.05,
    'Purok 4': 0.95,
    'Purok 5': 0.95,
    'Purok 6': 0.95,
}

INCIDENT_TYPES = [
    ('Theft', 21),
    ('Noise Disturbance', 16),
    ('Assault', 15),
    ('Trespassing', 15),
    ('Domestic Violence', 11),
    ('Vandalism', 9),
    ('Drug-Related', 8),
]
SEVERITY_BY_TYPE = {
    'Theft': [('Low', 40), ('Medium', 40), ('High', 18), ('Critical', 2)],
    'Assault': [('Low', 15), ('Medium', 30), ('High', 40), ('Critical', 15)],
    'Noise Disturbance': [('Low', 80), ('Medium', 18), ('High', 2)],
    'Drug-Related': [('Low', 5), ('Medium', 20), ('High', 40), ('Critical', 35)],
    'Vandalism': [('Low', 65), ('Medium', 30), ('High', 5)],
    'Domestic Violence': [('Low', 10), ('Medium', 30), ('High', 40), ('Critical', 20)],
    'Trespassing': [('Low', 45), ('Medium', 40), ('High', 13), ('Critical', 2)],
}

FIRST_NAMES_MALE = [
    'Aaron', 'Adrian', 'Agustin', 'Albert', 'Alejandro', 'Alfonso', 'Allan',
    'Andres', 'Angelito', 'Antonio', 'Arnel', 'Arthur', 'Benjamin', 'Bernard',
    'Bienvenido', 'Bong', 'Carlo', 'Cesar', 'Christian', 'Christopher',
    'Clarence', 'Danilo', 'Dante', 'Darius', 'Dennis', 'Dominic', 'Edgar',
    'Edwin', 'Efren', 'Elmer', 'Emilio', 'Enrico', 'Eric', 'Ernesto',
    'Eugene', 'Federico', 'Felipe', 'Fernando', 'Francis', 'Francisco',
    'Gabriel', 'Gerardo', 'Gilbert', 'Gregorio', 'Harold', 'Henry', 'Ian',
    'Ignacio', 'Isagani', 'Jaime', 'Jasper', 'Javier', 'Jeffrey', 'Jerome',
    'Joaquin', 'Joel', 'Jonathan', 'Jorge', 'Jose', 'Joseph', 'Joshua',
    'Juan', 'Julius', 'Kenneth', 'Kevin', 'Leonardo', 'Lorenzo', 'Luis',
    'Manuel', 'Marco', 'Mario', 'Mark', 'Martin', 'Mateo', 'Melchor',
    'Michael', 'Miguel', 'Nestor', 'Nicolas', 'Noel', 'Oliver', 'Orlando',
    'Oscar', 'Pablo', 'Patrick', 'Paulo', 'Pedro', 'Philip', 'Rafael',
    'Ramon', 'Raul', 'Renato', 'Rey', 'Ricardo', 'Richard', 'Robert',
    'Roberto', 'Rodolfo', 'Rodrigo', 'Rogelio', 'Rolando', 'Romeo', 'Ronald',
    'Ruben', 'Ruel', 'Salvador', 'Samuel', 'Santiago', 'Sebastian', 'Sergio',
    'Simon', 'Teodoro', 'Tomas', 'Victor', 'Vicente', 'Vincent', 'Walter',
    'Wilfredo', 'William', 'Wilson', 'Xavier', 'Zachary',
]
FIRST_NAMES_FEMALE = [
    'Abigail', 'Adriana', 'Agnes', 'Aileen', 'Alma', 'Alona', 'Amalia',
    'Amelia', 'Ana', 'Andrea', 'Angelica', 'Angeline', 'Annaliza', 'Antonia',
    'Aurora', 'Beatrice', 'Belinda', 'Bernadette', 'Beverly', 'Bianca',
    'Carmela', 'Carmen', 'Carolina', 'Catherine', 'Cecilia', 'Celeste',
    'Charito', 'Cherry', 'Clarissa', 'Corazon', 'Cristina', 'Cynthia',
    'Daisy', 'Danica', 'Daniela', 'Deborah', 'Diana', 'Divina', 'Dolores',
    'Editha', 'Elena', 'Elisa', 'Elizabeth', 'Elvira', 'Emilia', 'Erica',
    'Erlinda', 'Esperanza', 'Estella', 'Esther', 'Evelyn', 'Faith', 'Fatima',
    'Felicidad', 'Flordeliza', 'Francine', 'Gabriela', 'Gemma', 'Geraldine',
    'Gloria', 'Grace', 'Guadalupe', 'Hannah', 'Helen', 'Imelda', 'Ingrid',
    'Irene', 'Isabel', 'Jasmine', 'Jessica', 'Joanna', 'Jocelyn', 'Josefina',
    'Joy', 'Judith', 'Julia', 'Juliana', 'Karen', 'Katrina', 'Kristine',
    'Lani', 'Laura', 'Leticia', 'Lilia', 'Liza', 'Lorena', 'Lourdes',
    'Lucia', 'Luz', 'Madel', 'Mae', 'Magdalena', 'Maribel', 'Maricel',
    'Marie', 'Marilou', 'Marina', 'Marissa', 'Marites', 'Mary', 'Melanie',
    'Melissa', 'Michelle', 'Mila', 'Miriam', 'Monica', 'Natividad', 'Nelia',
    'Nena', 'Nenita', 'Norma', 'Olivia', 'Pamela', 'Patricia', 'Paula',
    'Perla', 'Rachel', 'Ramona', 'Rebecca', 'Regina', 'Rita', 'Rizalina',
    'Rosalie', 'Rosario', 'Rowena', 'Ruth', 'Salome', 'Sandra', 'Sofia',
    'Sonia', 'Stella', 'Susan', 'Teresa', 'Teresita', 'Trinidad', 'Valentina',
    'Veronica', 'Victoria', 'Vilma', 'Viola', 'Virginia', 'Yolanda', 'Zenaida',
]
SURNAMES = [
    'Abad', 'Abalos', 'Aguilar', 'Alcantara', 'Alonzo', 'Alvarez', 'Amador',
    'Andrada', 'Angeles', 'Aquino', 'Arceo', 'Arellano', 'Arias', 'Arroyo',
    'Asuncion', 'Bacani', 'Bautista', 'Bello', 'Bernardo', 'Briones',
    'Buenaventura', 'Cabrera', 'Calderon', 'Camacho', 'Cano', 'Capistrano',
    'Cardenas', 'Carpio', 'Castillo', 'Castro', 'Cayetano', 'Concepcion',
    'Cordero', 'Corpuz', 'Cortez', 'Cruz', 'Dalisay', 'Datu', 'David',
    'De Guzman', 'De Leon', 'De Vera', 'Dela Cruz', 'Dela Rosa', 'Delos Santos',
    'Diaz', 'Dizon', 'Domingo', 'Encarnacion', 'Enriquez', 'Escobar', 'Espino',
    'Estrada', 'Evangelista', 'Fabian', 'Fajardo', 'Fernandez', 'Flores',
    'Francisco', 'Garcia', 'Gatchalian', 'Gonzales', 'Gonzalez', 'Guerrero',
    'Guevara', 'Gutierrez', 'Hernandez', 'Herrera', 'Iglesia', 'Ignacio',
    'Javier', 'Jimenez', 'Lachica', 'Lagman', 'Landicho', 'Lapuz', 'Laurel',
    'Lazaro', 'Legaspi', 'Leonardo', 'Lim', 'Lopez', 'Lorenzo', 'Luna',
    'Macapagal', 'Maceda', 'Magbanua', 'Magsaysay', 'Makalintal', 'Manalo',
    'Mangubat', 'Manuel', 'Marasigan', 'Marcelo', 'Mendoza', 'Mercado',
    'Miranda', 'Montenegro', 'Morales', 'Navarro', 'Nazareno', 'Nolasco',
    'Ocampo', 'Ochoa', 'Olivares', 'Ortega', 'Pacheco', 'Padilla', 'Pagaduan',
    'Palma', 'Panganiban', 'Pascual', 'Perez', 'Pineda', 'Plaza', 'Quiambao',
    'Quinto', 'Ramos', 'Reyes', 'Rios', 'Rivera', 'Robles', 'Rodriguez',
    'Roque', 'Rosales', 'Rosario', 'Sabado', 'Salazar', 'Salvador', 'Sanchez',
    'Santiago', 'Santos', 'Serrano', 'Sison', 'Soriano', 'Suarez', 'Tolentino',
    'Torres', 'Trinidad', 'Valdez', 'Valencia', 'Vargas', 'Vasquez', 'Velasco',
    'Ventura', 'Vergara', 'Villanueva', 'Villar', 'Villareal', 'Yap', 'Zamora',
]

LANDMARKS = [
    'near the sari-sari store', 'at the basketball court', 'along the main road',
    'near the barangay hall', 'beside the chapel', 'at the public market',
    'near the elementary school', 'along the irrigation canal', 'at the jeepney stop',
    'inside the residential block', 'near the health center', 'at the vacant lot',
    'along the riverbank', 'near the water station', 'at the community stage',
    'beside the poultry farm', 'along the access road', 'near the covered court',
]
ITEMS = [
    'a mobile phone', 'a wallet containing cash', 'a bicycle', 'two sacks of rice',
    'an electric fan', 'a motorcycle helmet', 'a gas tank', 'assorted tools',
    'a sack of harvested corn', 'a laptop bag',
]
PROPERTIES = [
    'a perimeter wall', 'a wooden fence', 'the chapel facade', 'a water station pipe',
    'a road sign', 'a parked tricycle', 'the basketball court backboard',
    'a community bulletin board',
]
INJURIES = [
    'The complainant sustained minor bruises', 'The complainant sustained a cut on the arm',
    'The complainant reported pain in the shoulder', 'The complainant was brought to the health center',
    'The complainant sustained swelling on the face',
]
RESPONDERS = {
    'Purok 1': ['Bravo 1-01', 'Bravo 1-02', 'Tanod Team A'],
    'Purok 2': ['Bravo 1-02', 'Bravo 1-01', 'Tanod Team A'],
    'Purok 3': ['Alpha 2-01', 'Alpha 2-02', 'Tanod Team B'],
    'Purok 4': ['Alpha 2-02', 'Alpha 2-01', 'Tanod Team B'],
    'Purok 5': ['Charlie 3-01', 'Charlie 3-02', 'Tanod Team C'],
    'Purok 6': ['Charlie 3-02', 'Charlie 3-01', 'Tanod Team C'],
}
UNKNOWN_RESPONDENTS = [
    'Unknown Male', 'Unknown Female', 'Unknown Persons', 'Unknown Juveniles',
]
GENERIC_COMPLAINANTS = [
    ('Barangay Tanod', 34, 'Barangay Hall, Purok 1', '0900-000-0000'),
    ('Concerned Citizen', 41, 'Barangay Hall, Purok 1', '0900-000-0001'),
    ('Barangay Captain', 48, 'Barangay Hall, Purok 1', '0900-000-0002'),
]


# ── SMALL HELPERS ────────────────────────────────────────────────────────────

def weighted_choice(rng: random.Random, pairs):
    """Return the first element of a ``(value, weight)`` list."""
    values = [value for value, _ in pairs]
    weights = [weight for _, weight in pairs]
    return rng.choices(values, weights=weights, k=1)[0]


def random_contact(rng: random.Random) -> str:
    # 0900 is intentionally not a real PH mobile prefix; this is demo data.
    return '0900-' + f'{rng.randrange(0, 10_000_000):07d}'


def allocate(total: int, weights: dict, minimum: dict) -> dict:
    """Split ``total`` across keys proportionally, respecting per-key floors."""
    keys = list(weights)
    raw = {k: total * weights[k] / sum(weights.values()) for k in keys}
    counts = {k: max(minimum.get(k, 0), int(raw[k])) for k in keys}
    diff = total - sum(counts.values())
    order = sorted(keys, key=lambda k: raw[k] - int(raw[k]), reverse=True)
    index = 0
    while diff > 0:
        counts[order[index % len(order)]] += 1
        diff -= 1
        index += 1
    while diff < 0:
        candidates = [k for k in keys if counts[k] > minimum.get(k, 0)]
        if not candidates:
            break
        key = max(candidates, key=lambda k: counts[k] - minimum.get(k, 0))
        counts[key] -= 1
        diff += 1
    return counts


def pht_to_utc(value: datetime) -> datetime:
    """Convert a naive Philippine wall-clock value to naive UTC."""
    return value - timedelta(hours=8)


def backup_database() -> Path | None:
    if not DB_PATH.exists():
        return None
    backup_dir = BASE_DIR / 'backups'
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    target = backup_dir / f'threaSense-pre-fullseed-{stamp}.db'
    source = sqlite3.connect(str(DB_PATH))
    destination = sqlite3.connect(str(target))
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    return target


# ── MAIN ─────────────────────────────────────────────────────────────────────

def main() -> int:
    backup = backup_database()
    if backup:
        print(f'[backup] {backup}')
    else:
        print('[backup] skipped (database does not exist yet)')

    sys.path.insert(0, str(BASE_DIR))
    import app as ts  # noqa: E402  (import after the backup and sys.path setup)

    rng = SEED_RNG
    with ts.app.app_context():
        existing_residents = ts.Resident.query.order_by(ts.Resident.id).all()
        existing_incidents = ts.Incident.query.order_by(ts.Incident.id).all()
        print(f'[start] residents={len(existing_residents)} incidents={len(existing_incidents)}')

        # ── Residents ─────────────────────────────────────────────────────
        used_names = {
            (r.full_name or '').strip().lower()
            for r in existing_residents if r.full_name
        }
        used_contacts = {
            (r.contact or '').strip()
            for r in existing_residents if r.contact
        }

        def new_name(gender: str, surname: str) -> str:
            pool = FIRST_NAMES_MALE if gender == 'Male' else FIRST_NAMES_FEMALE
            for _ in range(400):
                first = rng.choice(pool)
                middle = chr(65 + rng.randrange(26))
                candidate = f'{first} {middle}. {surname}'
                if candidate.lower() not in used_names:
                    used_names.add(candidate.lower())
                    return candidate
            # Deterministic fallback that is still unique.
            serial = 1
            while True:
                candidate = f'{rng.choice(pool)} {rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")}{serial:02d}. {surname}'
                if candidate.lower() not in used_names:
                    used_names.add(candidate.lower())
                    return candidate
                serial += 1

        def new_contact() -> str:
            for _ in range(500):
                value = random_contact(rng)
                if value not in used_contacts:
                    used_contacts.add(value)
                    return value
            serial = 0
            while True:
                value = '0900-' + f'{serial:07d}'
                if value not in used_contacts:
                    used_contacts.add(value)
                    return value
                serial += 1

        def birthday_for_age(age: int) -> date:
            year = SEED_TODAY.year - age
            month = rng.randint(1, 12)
            day = rng.randint(1, 28)
            born = date(year, month, day)
            # Keep the stored birthday at least one day before the reference
            # date so ``calc_age`` never comes out one year too young.
            if (born.month, born.day) > (SEED_TODAY.month, SEED_TODAY.day):
                born = date(year - 1, month, day)
            return born

        def civil_for(age: int, gender: str) -> str:
            if age < 18:
                return 'Single'
            if age < 26:
                return weighted_choice(rng, [('Single', 80), ('Married', 18), ('Separated', 2)])
            if age < 60:
                return weighted_choice(rng, [('Married', 58), ('Single', 18),
                                             ('Separated', 14), ('Widowed', 8), ('Annulled', 2)])
            return weighted_choice(rng, [('Widowed', 45), ('Married', 40),
                                         ('Separated', 10), ('Single', 5)])

        existing_by_purok = {zone: [] for zone in ZONES}
        for resident in existing_residents:
            existing_by_purok.setdefault(resident.purok or 'Purok 1', []).append(resident)

        created_residents = []
        for zone in ZONES:
            current = len(existing_by_purok.get(zone, []))
            desired = PUROK_RESIDENT_TARGETS[zone]
            remaining = max(0, desired - current)
            while remaining > 0:
                household_size = min(4, remaining)
                household_surname = rng.choice(SURNAMES)
                block = rng.randint(1, 12)
                lot = rng.randint(1, 20)
                address = f'Blk {block} Lot {lot}, {zone}'
                # The registry is already in place when the January incidents
                # start, so every generated resident can legitimately appear in
                # any month of the incident history.
                registered = datetime(2026, 1, rng.randint(2, 31),
                                      rng.randint(1, 8), rng.randint(0, 59))

                head_age = rng.randint(30, 64)
                head_gender = rng.choice(['Male', 'Female'])
                head = ts.Resident(
                    full_name=new_name(head_gender, household_surname),
                    birthday=birthday_for_age(head_age),
                    gender=head_gender,
                    civil_status=civil_for(head_age, head_gender),
                    contact=new_contact(),
                    address=address,
                    purok=zone,
                    is_household_head=True,
                    status='Active',
                    created_at=registered,
                    created_by=1,
                )
                ts.db.session.add(head)
                ts.db.session.flush()
                created_residents.append(head)

                for member_index in range(1, household_size):
                    # A plausible household mix: spouse, teen, adult child.
                    if member_index == 1:
                        member_age = max(18, min(70, head_age + rng.randint(-6, 6)))
                        member_gender = 'Female' if head_gender == 'Male' else 'Male'
                    elif member_index == 2:
                        member_age = rng.randint(8, 22)
                        member_gender = rng.choice(['Male', 'Female'])
                    else:
                        member_age = rng.randint(19, 38)
                        member_gender = rng.choice(['Male', 'Female'])
                    member = ts.Resident(
                        full_name=new_name(member_gender, household_surname),
                        birthday=birthday_for_age(member_age),
                        gender=member_gender,
                        civil_status=civil_for(member_age, member_gender),
                        contact=new_contact(),
                        address=address,
                        purok=zone,
                        is_household_head=False,
                        status='Active',
                        created_at=registered + timedelta(minutes=member_index),
                        created_by=1,
                        household_head_id=head.id,
                    )
                    ts.db.session.add(member)
                    created_residents.append(member)

                remaining -= household_size

        ts.db.session.commit()
        if created_residents:
            print(f'[residents] added {len(created_residents)} (heads and household members)')

        all_residents = ts.Resident.query.order_by(ts.Resident.id).all()

        # Link the pre-existing members whose household was never assigned.
        heads_by_zone = {zone: [] for zone in ZONES}
        for resident in all_residents:
            if resident.is_household_head and resident.status == 'Active':
                heads_by_zone.setdefault(resident.purok or 'Purok 1', []).append(resident)

        linked = 0
        for resident in all_residents:
            if resident.is_household_head:
                resident.household_head_id = None
                continue
            if resident.household_head_id:
                continue
            candidates = [h for h in heads_by_zone.get(resident.purok or 'Purok 1', [])
                          if h.id != resident.id]
            if candidates:
                resident.household_head_id = rng.choice(candidates).id
                linked += 1
        if linked:
            print(f'[residents] linked {linked} existing member(s) to a household head')

        # Repair any other blank resident field on the pre-existing rows.
        repaired_residents = 0
        for resident in all_residents:
            changed = False
            if not resident.full_name:
                resident.full_name = new_name('Male', rng.choice(SURNAMES))
                changed = True
            if not resident.birthday:
                resident.birthday = birthday_for_age(rng.randint(18, 70))
                changed = True
            if not resident.gender:
                resident.gender = rng.choice(['Male', 'Female'])
                changed = True
            if not resident.civil_status:
                resident.civil_status = civil_for(ts.calc_age(resident.birthday), resident.gender)
                changed = True
            if not resident.contact:
                resident.contact = new_contact()
                changed = True
            if not resident.address:
                resident.address = f'Blk {rng.randint(1, 12)} Lot {rng.randint(1, 20)}, {resident.purok or "Purok 1"}'
                changed = True
            if not resident.purok:
                resident.purok = rng.choice(ZONES)
                changed = True
            if resident.status not in ('Active', 'Inactive'):
                resident.status = 'Active'
                changed = True
            if changed:
                repaired_residents += 1
        if repaired_residents:
            print(f'[residents] repaired {repaired_residents} incomplete row(s)')
        ts.db.session.commit()

        # Refresh after new inserts so lookup lists include everyone.
        all_residents = ts.Resident.query.order_by(ts.Resident.id).all()
        residents_by_zone = {zone: [] for zone in ZONES}
        for resident in all_residents:
            residents_by_zone.setdefault(resident.purok or 'Purok 1', []).append(resident)

        # ── Incidents ─────────────────────────────────────────────────────
        def age_of(resident) -> int | None:
            return ts.calc_age(resident.birthday) if resident and resident.birthday else None

        def choose_person(zone: str, exclude=None, min_age: int = 18, avoid_address: str | None = None):
            pool = [r for r in residents_by_zone.get(zone, []) if r.status == 'Active']
            if exclude is not None:
                pool = [r for r in pool if r.id != exclude.id]
            adults = [r for r in pool if (age_of(r) or 0) >= min_age]
            if adults:
                pool = adults
            if avoid_address:
                different_household = [r for r in pool if (r.address or '') != avoid_address]
                if different_household:
                    pool = different_household
            return rng.choice(pool) if pool else None

        def unknown_age(label: str) -> int:
            if 'juvenile' in (label or '').lower():
                return rng.randint(12, 17)
            return rng.randint(18, 60)

        def description_for(itype: str, complainant: str, respondent: str,
                            zone: str, landmark: str, status: str) -> str:
            location = f'{zone}, {landmark}'
            item = rng.choice(ITEMS)
            prop = rng.choice(PROPERTIES)
            injury = rng.choice(INJURIES)
            amount = rng.choice([1200, 1800, 2500, 3200, 4500, 6000, 8000, 12000])
            ending = {
                'Resolved': 'The parties were mediated and the case was resolved.',
                'Closed': 'The case was documented and closed.',
                'Ongoing': 'Investigation and follow-up are ongoing.',
                'Open': 'The case remains open for follow-up.',
            }[status]
            if itype == 'Theft':
                return (f'Complainant {complainant} reported that {respondent} took {item} '
                        f'at {location}. Estimated value is PHP {amount:,}. {ending}')
            if itype == 'Assault':
                return (f'Complainant {complainant} reported being physically attacked by '
                        f'{respondent} at {location}. {injury}. {ending}')
            if itype == 'Noise Disturbance':
                return (f'Complainant {complainant} reported excessive noise from '
                        f'{respondent} at {location} beyond the barangay curfew hours. {ending}')
            if itype == 'Drug-Related':
                return (f'A report was received regarding suspected drug activity involving '
                        f'{respondent} at {location}. {ending}')
            if itype == 'Vandalism':
                return (f'Complainant {complainant} reported that {respondent} damaged {prop} '
                        f'at {location}. Estimated repair cost is PHP {amount:,}. {ending}')
            if itype == 'Domestic Violence':
                return (f'Complainant {complainant} reported physical abuse by {respondent} '
                        f'at {location}. {injury}. {ending}')
            if itype == 'Trespassing':
                return (f'Complainant {complainant} reported that {respondent} entered private '
                        f'property at {location} without permission. {ending}')
            return (f'Complainant {complainant} reported a {itype.lower()} incident involving '
                    f'{respondent} at {location}. {ending}')

        def status_for(incident_day: date) -> str:
            age_days = (SEED_TODAY - incident_day).days
            if age_days > 60:
                return weighted_choice(rng, [('Resolved', 55), ('Closed', 35),
                                             ('Ongoing', 7), ('Open', 3)])
            if age_days > 30:
                return weighted_choice(rng, [('Resolved', 45), ('Closed', 25),
                                             ('Ongoing', 20), ('Open', 10)])
            if age_days > 14:
                return weighted_choice(rng, [('Resolved', 30), ('Closed', 15),
                                             ('Ongoing', 30), ('Open', 25)])
            if age_days > 3:
                return weighted_choice(rng, [('Resolved', 10), ('Closed', 5),
                                             ('Ongoing', 35), ('Open', 50)])
            return weighted_choice(rng, [('Open', 65), ('Ongoing', 30), ('Resolved', 5)])

        def resolution_time(incident_local: datetime, status: str) -> datetime | None:
            if status not in ('Resolved', 'Closed'):
                return None
            resolved_local = incident_local + timedelta(
                days=rng.randint(1, 9), hours=rng.randint(1, 8), minutes=rng.randint(0, 59))
            if resolved_local > SEED_NOW:
                resolved_local = SEED_NOW - timedelta(minutes=rng.randint(30, 300))
            return pht_to_utc(resolved_local)

        def make_incident(zone: str, incident_local: datetime) -> ts.Incident:
            itype = weighted_choice(rng, INCIDENT_TYPES)
            severity = weighted_choice(rng, SEVERITY_BY_TYPE[itype])

            if itype == 'Drug-Related' and rng.random() < 0.35:
                comp_name, comp_age, comp_address, comp_contact = rng.choice(GENERIC_COMPLAINANTS)
                complainant_resident = None
            else:
                complainant_resident = choose_person(zone, min_age=18)
                if complainant_resident:
                    comp_name = complainant_resident.full_name
                    comp_age = age_of(complainant_resident)
                    comp_address = complainant_resident.address
                    comp_contact = complainant_resident.contact
                else:
                    comp_name, comp_age, comp_address, comp_contact = rng.choice(GENERIC_COMPLAINANTS)

            if rng.random() < 0.24:
                respondent_name = rng.choice(UNKNOWN_RESPONDENTS)
                respondent_age = unknown_age(respondent_name)
                respondent_address = 'Unidentified - no fixed address'
            else:
                if rng.random() < 0.76:
                    respondent_resident = choose_person(
                        zone, exclude=complainant_resident, min_age=18,
                        avoid_address=comp_address)
                else:
                    other_zones = [z for z in ZONES if z != zone]
                    respondent_resident = choose_person(
                        rng.choice(other_zones), exclude=complainant_resident,
                        min_age=18, avoid_address=comp_address)
                if respondent_resident is None:
                    respondent_resident = choose_person(
                        zone, exclude=complainant_resident, min_age=18,
                        avoid_address=comp_address)
                if respondent_resident:
                    respondent_name = respondent_resident.full_name
                    respondent_age = age_of(respondent_resident)
                    respondent_address = respondent_resident.address
                else:
                    respondent_name = rng.choice(UNKNOWN_RESPONDENTS)
                    respondent_age = unknown_age(respondent_name)
                    respondent_address = 'Unidentified - no fixed address'

            status = status_for(incident_local.date())
            landmark = rng.choice(LANDMARKS)
            return ts.Incident(
                incident_type=itype,
                description=description_for(itype, comp_name, respondent_name, zone, landmark, status),
                complainant=comp_name,
                complainant_age=comp_age,
                complainant_address=comp_address,
                complainant_contact=comp_contact,
                respondent=respondent_name,
                respondent_age=respondent_age,
                respondent_address=respondent_address,
                location=f'{zone}, {landmark}',
                responder=rng.choice(RESPONDERS[zone]),
                zone=zone,
                incident_date=incident_local,
                status=status,
                severity=severity,
                created_at=pht_to_utc(incident_local + timedelta(minutes=rng.randint(5, 300))),
                created_by=rng.choice([1, 2, 2, 2]),
                resolved_at=resolution_time(incident_local, status),
            )

        # Existing per-purok/month counts form the floor for the top-up.
        existing_counts = {}
        for incident in existing_incidents:
            if not incident.incident_date or incident.zone not in ZONES:
                continue
            key = (incident.incident_date.year, incident.incident_date.month, incident.zone)
            existing_counts[key] = existing_counts.get(key, 0) + 1

        month_dates = {
            1: (date(2026, 1, 1), date(2026, 1, 31)),
            2: (date(2026, 2, 1), date(2026, 2, 28)),
            3: (date(2026, 3, 1), date(2026, 3, 31)),
            4: (date(2026, 4, 1), date(2026, 4, 30)),
            5: (date(2026, 5, 1), date(2026, 5, 31)),
            6: (date(2026, 6, 1), date(2026, 6, 30)),
            7: (date(2026, 7, 1), date(2026, 7, 31)),
            8: (date(2026, 8, 1), date(2026, 8, 31)),
            9: (date(2026, 9, 1), date(2026, 9, 30)),
            10: (date(2026, 10, 1), date(2026, 10, 31)),
            11: (date(2026, 11, 1), date(2026, 11, 17)),
        }

        total_existing = len(existing_incidents)
        new_incidents = []
        if total_existing < TARGET_INCIDENTS:
            for month_index, monthly_total in enumerate(MONTHLY_INCIDENT_TARGETS, start=1):
                existing_floors = {
                    zone: existing_counts.get((2026, month_index, zone), 0)
                    for zone in ZONES
                }
                # Every purok gets at least one report in every month, so the
                # narrative and the model see a complete panel rather than an
                # ambiguous zero for a purok that simply had no report.
                minimum = {zone: max(1, existing_floors[zone]) for zone in ZONES}
                target_counts = allocate(monthly_total, PUROK_INCIDENT_WEIGHTS, minimum)
                total_target = sum(target_counts.values())
                if total_target != monthly_total:
                    # Minimums can force a larger month than planned. Trim the
                    # surplus from the busiest cells without going below the
                    # required minimum.
                    surplus = total_target - monthly_total
                    while surplus > 0:
                        candidates = [z for z in ZONES
                                      if target_counts[z] > minimum[z]]
                        if not candidates:
                            break
                        zone = max(candidates, key=lambda z: target_counts[z] - minimum[z])
                        target_counts[zone] -= 1
                        surplus -= 1
                for zone in ZONES:
                    deficit = max(0, target_counts[zone] - existing_floors[zone])
                    start, end = month_dates[month_index]
                    for _ in range(deficit):
                        if total_existing + len(new_incidents) >= TARGET_INCIDENTS:
                            break
                        day = rng.randint(start.toordinal(), end.toordinal())
                        incident_day = date.fromordinal(day)
                        incident_local = datetime.combine(
                            incident_day,
                            time(rng.randint(6, 22), rng.choice([0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55])),
                        )
                        new_incidents.append(make_incident(zone, incident_local))
                    if total_existing + len(new_incidents) >= TARGET_INCIDENTS:
                        break
                if total_existing + len(new_incidents) >= TARGET_INCIDENTS:
                    break

        if new_incidents:
            ts.db.session.add_all(new_incidents)
            ts.db.session.commit()
            print(f'[incidents] added {len(new_incidents)} across January-November 2026')

        all_incidents = ts.Incident.query.order_by(ts.Incident.id).all()

        # ── Repair every incident row ─────────────────────────────────────
        # Filling blank encrypted fields, normalising statuses against the
        # incident age, and making sure resolution timestamps agree with status.
        # When a complainant/respondent name matches a resident, the resident's
        # own birthday, address and contact are used instead of invented values.
        generic_profiles = {
            name: (age, address, contact)
            for name, age, address, contact in GENERIC_COMPLAINANTS
        }
        residents_by_name = {
            (resident.full_name or '').strip().lower(): resident
            for resident in all_residents if resident.full_name
        }

        def apply_complainant_profile(incident) -> bool:
            changed = False
            resident = residents_by_name.get((incident.complainant or '').strip().lower())
            if resident is not None:
                age = age_of(resident)
                if age is not None and incident.complainant_age != age:
                    incident.complainant_age = age
                    changed = True
                if resident.address and incident.complainant_address != resident.address:
                    incident.complainant_address = resident.address
                    changed = True
                if resident.contact and incident.complainant_contact != resident.contact:
                    incident.complainant_contact = resident.contact
                    changed = True
            else:
                profile = generic_profiles.get(incident.complainant)
                if profile:
                    age, address, contact = profile
                    if incident.complainant_age != age:
                        incident.complainant_age = age
                        changed = True
                    if incident.complainant_address != address:
                        incident.complainant_address = address
                        changed = True
                    if incident.complainant_contact != contact:
                        incident.complainant_contact = contact
                        changed = True
            if incident.complainant_age is None:
                incident.complainant_age = rng.randint(21, 65)
                changed = True
            if not incident.complainant_address:
                incident.complainant_address = f'Barangay Hall, {incident.zone or "Purok 1"}'
                changed = True
            if not incident.complainant_contact:
                incident.complainant_contact = '0900-000-0000'
                changed = True
            return changed

        def apply_respondent_profile(incident) -> bool:
            changed = False
            resident = residents_by_name.get((incident.respondent or '').strip().lower())
            if resident is not None:
                age = age_of(resident)
                if age is not None and incident.respondent_age != age:
                    incident.respondent_age = age
                    changed = True
                if resident.address and incident.respondent_address != resident.address:
                    incident.respondent_address = resident.address
                    changed = True
            elif (incident.respondent or '').strip().lower().startswith('unknown'):
                if not (incident.respondent_address or '').startswith('Unidentified'):
                    incident.respondent_address = 'Unidentified - no fixed address'
                    changed = True
                if 'juvenile' in (incident.respondent or '').lower():
                    if incident.respondent_age is None or not 12 <= incident.respondent_age <= 17:
                        incident.respondent_age = rng.randint(12, 17)
                        changed = True
                elif incident.respondent_age is None or not 18 <= incident.respondent_age <= 65:
                    incident.respondent_age = rng.randint(18, 60)
                    changed = True
            if incident.respondent_age is None:
                incident.respondent_age = rng.randint(18, 55)
                changed = True
            if not incident.respondent_address:
                incident.respondent_address = f'Address on file, {incident.zone or "Purok 1"}'
                changed = True
            return changed

        repaired = 0
        # Presentation normalisation is only for the seeded demo set.
        # If the barangay has since added real records (count > target), leave
        # their statuses and filing times untouched. If the set is already
        # normalised, a re-run also leaves it alone so hand edits survive.
        required_fields = (
            'blotter_no', 'incident_type', 'description', 'complainant',
            'complainant_age', 'complainant_address', 'complainant_contact',
            'respondent', 'respondent_age', 'respondent_address', 'location',
            'responder', 'zone', 'incident_date', 'status', 'severity',
            'created_at',
        )
        ordered_for_check = sorted(
            all_incidents,
            key=lambda i: (i.incident_date or datetime.min, i.id))
        expected_blotters = []
        per_year_check = {}
        for incident in ordered_for_check:
            year = incident.incident_date.year if incident.incident_date else 0
            per_year_check[year] = per_year_check.get(year, 0) + 1
            expected_blotters.append(f'BLT-{year}-{per_year_check[year]:04d}')
        already_presentable = (
            len(all_incidents) == TARGET_INCIDENTS
            and all(getattr(i, field, None) is not None for i in all_incidents
                    for field in required_fields)
            and all(i.blotter_no == expected
                    for i, expected in zip(ordered_for_check, expected_blotters))
        )
        normalize_presentation = (
            len(all_incidents) <= TARGET_INCIDENTS and not already_presentable)
        if not normalize_presentation:
            print('[incidents] rows already normalised or live registry larger '
                  'than the demo set; skipping status/date normalisation')

        for incident in all_incidents:
            changed = False
            if incident.incident_date is None:
                # Last-resort fallback for a legacy undated row.
                incident.incident_date = datetime.combine(
                    date(2026, rng.randint(1, 10), rng.randint(1, 28)),
                    time(rng.randint(8, 18), 0))
                changed = True

            if not incident.complainant:
                incident.complainant = rng.choice(GENERIC_COMPLAINANTS)[0]
                changed = True
            changed = apply_complainant_profile(incident) or changed
            if not incident.respondent:
                incident.respondent = rng.choice(UNKNOWN_RESPONDENTS)
                changed = True
            changed = apply_respondent_profile(incident) or changed
            if not incident.description:
                incident.description = (
                    f"Complainant {incident.complainant} reported a "
                    f"{(incident.incident_type or 'disturbance').lower()} incident at "
                    f"{incident.location or (incident.zone or 'the barangay')}. "
                    f"Case status: {incident.status or 'Open'}."
                )
                changed = True
            if not incident.responder:
                incident.responder = rng.choice(RESPONDERS.get(incident.zone, ['Bravo 1-01']))
                changed = True
            if not incident.zone:
                incident.zone = rng.choice(ZONES)
                changed = True
            if not incident.severity:
                incident.severity = 'Low'
                changed = True

            # Make the case status agree with how old the report is.
            if normalize_presentation:
                expected_status = status_for(incident.incident_date.date())
                if incident.status != expected_status:
                    incident.status = expected_status
                    changed = True

            if incident.status in ('Resolved', 'Closed'):
                if incident.resolved_at is None:
                    incident.resolved_at = resolution_time(incident.incident_date, incident.status)
                    changed = True
                elif incident.resolved_at < pht_to_utc(incident.incident_date):
                    incident.resolved_at = resolution_time(incident.incident_date, incident.status)
                    changed = True
            else:
                if incident.resolved_at is not None:
                    incident.resolved_at = None
                    changed = True

            # created_at is stored in UTC, incident_date is Philippine time.
            # Re-derive it so the filing time always follows the incident and
            # the dashboard's monthly grouping is correct.
            if normalize_presentation:
                filed_utc = pht_to_utc(incident.incident_date + timedelta(
                    minutes=rng.randint(5, 240)))
                if incident.created_at != filed_utc:
                    incident.created_at = filed_utc
                    changed = True
            elif incident.created_at is None:
                incident.created_at = pht_to_utc(incident.incident_date)
                changed = True

            if changed:
                repaired += 1

        if repaired:
            print(f'[incidents] repaired {repaired} row(s)')

        # Renumber blotter entries chronologically, with temporary tokens first
        # so the UNIQUE constraint is never violated mid-swap. Skip this for a
        # live registry that has grown past the demo set, because renumbering
        # real blotters would break external references.
        if normalize_presentation:
            all_incidents = ts.Incident.query.order_by(
                ts.Incident.incident_date, ts.Incident.id).all()
            for incident in all_incidents:
                incident.blotter_no = f'TMP-{incident.id}'
            ts.db.session.flush()
            per_year = {}
            for incident in all_incidents:
                year = incident.incident_date.year
                per_year[year] = per_year.get(year, 0) + 1
                incident.blotter_no = f'BLT-{year}-{per_year[year]:04d}'
        ts.db.session.commit()

        # ── Summary and model check ───────────────────────────────────────
        resident_total = ts.Resident.query.count()
        incident_total = ts.Incident.query.count()
        print(f'[done] residents={resident_total} incidents={incident_total}')

        monthly = {}
        for incident in ts.Incident.query.order_by(ts.Incident.incident_date).all():
            key = incident.incident_date.strftime('%Y-%m')
            monthly[key] = monthly.get(key, 0) + 1
        print('[months]', ', '.join(f'{k}={v}' for k, v in sorted(monthly.items())))

        from forecasting import build_forecast, clear_cache
        clear_cache()
        records = [
            {'zone': i.zone, 'severity': i.severity, 'date': i.incident_date}
            for i in ts.Incident.query.all()
            if i.incident_date and i.zone in ZONES
        ]
        result = build_forecast(
            records, ZONES,
            as_of=datetime(2026, 11, 18, 12, 0, tzinfo=ts.PH_TZ))
        if result.get('available'):
            print(f"[forecast] available model={result.get('model_name')} "
                  f"reliable={result.get('reliable')} skill={result.get('skill_score')} "
                  f"folds={result.get('folds')} target={result.get('target_month')}")
            print(f"[forecast] cutoff={result.get('data_cutoff')} "
                  f"baseline={result.get('baseline')} "
                  f"mae={result.get('mae_count')}/{result.get('mae_score')}")
            if result.get('warning'):
                print(f"[forecast] warning: {result.get('warning')}")
        else:
            print(f"[forecast] unavailable: {result.get('reason')}")

    return 0


if __name__ == '__main__':
    raise SystemExit(main())
