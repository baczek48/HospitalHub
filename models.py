import uuid
from dataclasses import dataclass, field
from typing import List


@dataclass
class Credential:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    login: str = ""
    password: str = ""
    note: str = ""
    admin_only: bool = False


@dataclass
class Machine:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    ip: str = ""
    name: str = ""
    description: str = ""
    credentials: List[Credential] = field(default_factory=list)
    connection_type: str = "SSH"   # "SSH" | "RDP" | "WWW"
    rdp_port: str = "3389"
    rdp_drives: List[str] = field(default_factory=list)  # e.g. ["C:", "D:"]
    www_url: str = ""              # URL for WWW connections (e.g. PAM portal)
    admin_only: bool = False
    # „Stan bazy” (2026-12-11): maszyna bazodanowa Oracle – przycisk zbierania stanu bazy do panelu AMMS
    # w głównym oknie i na pasku okna terminala (obserwatorium.py).
    db_state: bool = False


@dataclass
class Database:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    host: str = ""
    port: str = "1433"
    name: str = ""
    db_type: str = "MSSQL"
    credentials: List[Credential] = field(default_factory=list)
    note: str = ""
    admin_only: bool = False


@dataclass
class Hospital:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    machines: List[Machine] = field(default_factory=list)
    databases: List[Database] = field(default_factory=list)
    notes: str = ""
    # AMMS button in the hospital header (2026-10-26): the web AMMS of this
    # hospital and the account the button signs in with.
    amms_url: str = ""
    amms_login: str = ""
    amms_password: str = ""
    # "Aktualizacja" tab of HospitalHub Portable (2026-11-15): the upgrade
    # plan — machine order, groups and command buttons (upgrade_plan.py).
    upgrade: dict = field(default_factory=dict)
    # "SI" tab of HospitalHub Portable (2026-11-19): the Serwer Integracji
    # machine and its modules' folder (si_docker.py).
    si: dict = field(default_factory=dict)


VPN_PROVIDERS_BUILTIN = [
    "FortiClient",
    "GlobalProtect",
    "Stormshield",
    "Barracuda",
    "SonicWall NetExtender",
    "Hillstone Secure Connect",
    "Windows VPN",
]

VPN_PROVIDERS = list(VPN_PROVIDERS_BUILTIN)


def refresh_vpn_providers(custom: list[str] | None = None):
    """Rebuild VPN_PROVIDERS from builtins + custom list."""
    VPN_PROVIDERS.clear()
    VPN_PROVIDERS.extend(VPN_PROVIDERS_BUILTIN)
    if custom:
        for name in custom:
            if name and name not in VPN_PROVIDERS:
                VPN_PROVIDERS.append(name)


@dataclass
class VpnProfile:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    provider: str = "FortiClient"
    server: str = ""
    port: str = ""
    login: str = ""
    password: str = ""
    group: str = ""
    domain: str = ""
    notes: str = ""
    app_path: str = ""          # custom path to VPN client executable
    profile_name: str = ""      # connection profile name inside VPN client
    requires_2fa: bool = False  # whether this profile needs OTP/SMS/email code
    # AMMS button on the VPN card (2026-10-26), as in the hospital header.
    amms_url: str = ""
    amms_login: str = ""
    amms_password: str = ""


def vpn_to_dict(profiles: List[VpnProfile]) -> dict:
    return {"vpn_profiles": [
        {"id": p.id, "name": p.name, "provider": p.provider,
         "server": p.server, "port": p.port, "login": p.login,
         "password": p.password, "group": p.group, "domain": p.domain,
         "notes": p.notes, "app_path": p.app_path,
         "profile_name": p.profile_name, "requires_2fa": p.requires_2fa,
         "amms_url": p.amms_url, "amms_login": p.amms_login,
         "amms_password": p.amms_password}
        for p in profiles
    ]}


def vpn_from_dict(data: dict) -> List[VpnProfile]:
    return [
        VpnProfile(
            id=d.get("id", str(uuid.uuid4())),
            name=d.get("name", ""),
            provider=d.get("provider", "FortiClient"),
            server=d.get("server", ""),
            port=d.get("port", ""),
            login=d.get("login", ""),
            password=d.get("password", ""),
            group=d.get("group", ""),
            domain=d.get("domain", ""),
            notes=d.get("notes", ""),
            app_path=d.get("app_path", ""),
            profile_name=d.get("profile_name", ""),
            requires_2fa=d.get("requires_2fa", False),
            amms_url=d.get("amms_url", ""),
            amms_login=d.get("amms_login", ""),
            amms_password=d.get("amms_password", ""),
        )
        for d in data.get("vpn_profiles", [])
    ]


def to_dict(hospitals: List[Hospital]) -> dict:
    return {"hospitals": [_hospital_to_dict(h) for h in hospitals]}


def from_dict(data: dict) -> List[Hospital]:
    return [_hospital_from_dict(h) for h in data.get("hospitals", [])]


def _hospital_to_dict(h: Hospital) -> dict:
    return {
        "id": h.id,
        "name": h.name,
        "notes": h.notes,
        "machines": [_machine_to_dict(m) for m in h.machines],
        "databases": [_database_to_dict(d) for d in h.databases],
        "amms_url": h.amms_url,
        "amms_login": h.amms_login,
        "amms_password": h.amms_password,
        **({"upgrade": h.upgrade} if h.upgrade else {}),
        **({"si": h.si} if h.si else {}),
    }


def _machine_to_dict(m: Machine) -> dict:
    return {
        "id": m.id,
        "ip": m.ip,
        "name": m.name,
        "description": m.description,
        "connection_type": m.connection_type,
        "rdp_port": m.rdp_port,
        "rdp_drives": m.rdp_drives,
        "www_url": m.www_url,
        "admin_only": m.admin_only,
        "db_state": m.db_state,
        "credentials": [
            {"id": c.id, "login": c.login, "password": c.password,
             "note": c.note, "admin_only": c.admin_only}
            for c in m.credentials
        ],
    }


def _database_to_dict(d: Database) -> dict:
    return {
        "id": d.id,
        "host": d.host,
        "port": d.port,
        "name": d.name,
        "db_type": d.db_type,
        "credentials": [
            {"id": c.id, "login": c.login, "password": c.password,
             "note": c.note, "admin_only": c.admin_only}
            for c in d.credentials
        ],
        "note": d.note,
        "admin_only": d.admin_only,
    }


def _hospital_from_dict(d: dict) -> Hospital:
    return Hospital(
        id=d.get("id", str(uuid.uuid4())),
        name=d.get("name", ""),
        notes=d.get("notes", ""),
        machines=[_machine_from_dict(m) for m in d.get("machines", [])],
        databases=[_database_from_dict(db) for db in d.get("databases", [])],
        amms_url=d.get("amms_url", ""),
        amms_login=d.get("amms_login", ""),
        amms_password=d.get("amms_password", ""),
        upgrade=d.get("upgrade") if isinstance(d.get("upgrade"), dict) else {},
        si=d.get("si") if isinstance(d.get("si"), dict) else {},
    )


def _machine_from_dict(d: dict) -> Machine:
    return Machine(
        id=d.get("id", str(uuid.uuid4())),
        ip=d.get("ip", ""),
        name=d.get("name", ""),
        description=d.get("description", ""),
        connection_type=d.get("connection_type", "SSH"),
        rdp_port=d.get("rdp_port", "3389"),
        rdp_drives=d.get("rdp_drives", []),
        www_url=d.get("www_url", ""),
        admin_only=d.get("admin_only", False),
        db_state=bool(d.get("db_state", False)),
        credentials=[
            Credential(
                id=c.get("id", str(uuid.uuid4())),
                login=c.get("login", ""),
                password=c.get("password", ""),
                note=c.get("note", ""),
                admin_only=c.get("admin_only", False),
            )
            for c in d.get("credentials", [])
        ],
    )


def _database_from_dict(d: dict) -> Database:
    # Migrate legacy single-credential format (login/password fields)
    raw_creds = d.get("credentials")
    if raw_creds is not None:
        credentials = [
            Credential(
                id=c.get("id", str(uuid.uuid4())),
                login=c.get("login", ""),
                password=c.get("password", ""),
                note=c.get("note", ""),
                admin_only=c.get("admin_only", False),
            )
            for c in raw_creds
        ]
    elif d.get("login"):
        credentials = [Credential(login=d["login"],
                                  password=d.get("password", ""),
                                  note="")]
    else:
        credentials = []
    return Database(
        id=d.get("id", str(uuid.uuid4())),
        host=d.get("host", ""),
        port=d.get("port", "1433"),
        name=d.get("name", ""),
        db_type=d.get("db_type", "MSSQL"),
        credentials=credentials,
        note=d.get("note", ""),
        admin_only=d.get("admin_only", False),
    )
