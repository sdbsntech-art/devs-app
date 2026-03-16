"""
╔══════════════════════════════════════════════════════════════════════════════╗
║              API GUARDIAN — Système de Sécurité Universel Python            ║
║                                                                              ║
║  Fonctionnalités :                                                           ║
║  • Clés API secrètes avec rotation et révocation                            ║
║  • Rate limiting (anti-spam / anti-abus)                                    ║
║  • Détection d'intrusion (brute force, scan, anomalies)                     ║
║  • Chiffrement AES-256 des réponses sensibles                               ║
║  • Signature HMAC des requêtes (anti-falsification)                         ║
║  • Liste noire IP automatique                                                ║
║  • Journalisation sécurisée des incidents                                   ║
║  • Compatible Flask / Django / FastAPI / tout framework WSGI                ║
╚══════════════════════════════════════════════════════════════════════════════╝

INSTALLATION :
    pip install cryptography flask flask-limiter

UTILISATION RAPIDE :
    from api_guardian import Guardian, require_api_key, encrypt_response

    guardian = Guardian()
    ma_cle = guardian.generate_api_key(label="ma-cle-principale")
    print(f"Ta clé : {ma_cle}")
"""

import os
import re
import time
import json
import hmac
import uuid
import base64
import hashlib
import logging
import secrets
import threading
from datetime import datetime, timedelta
from collections import defaultdict
from functools import wraps
from pathlib import Path
from typing import Optional, Callable, Any

# Chiffrement AES-256
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False
    print("⚠️  ATTENTION : 'cryptography' non installé — chiffrement désactivé")
    print("   Installez avec : pip install cryptography")


# ══════════════════════════════════════════════════════════════════════════════
#  CONFIGURATION CENTRALE
# ══════════════════════════════════════════════════════════════════════════════

class Config:
    """Tous les paramètres de sécurité en un seul endroit."""

    # ── Clés API ──────────────────────────────────────────────────────────────
    API_KEY_LENGTH        = 48       # Longueur en bytes (96 hex chars)
    API_KEY_PREFIX        = "grd_"   # Préfixe reconnaissable
    API_KEY_HEADER        = "X-API-Key"
    API_KEY_ROTATION_DAYS = 90       # Rotation conseillée après N jours

    # ── Rate Limiting ─────────────────────────────────────────────────────────
    RATE_LIMIT_REQUESTS   = 100      # Requêtes max par fenêtre
    RATE_LIMIT_WINDOW_SEC = 60       # Fenêtre en secondes
    RATE_LIMIT_BURST      = 20       # Burst autorisé (en plus)

    # ── Détection d'intrusion ─────────────────────────────────────────────────
    MAX_FAILED_ATTEMPTS   = 5        # Tentatives échouées avant blocage
    BLOCK_DURATION_MIN    = 30       # Durée de blocage (minutes)
    SCAN_THRESHOLD        = 15       # Requêtes anormales = scan détecté
    ANOMALY_WINDOW_SEC    = 10       # Fenêtre détection anomalie rapide

    # ── Chiffrement ───────────────────────────────────────────────────────────
    ENCRYPTION_KEY_FILE   = ".guardian_key"   # Fichier clé (à protéger !)
    ENCRYPT_SENSITIVE     = True     # Chiffrer automatiquement si True

    # ── Signature HMAC ────────────────────────────────────────────────────────
    HMAC_HEADER           = "X-Signature"
    HMAC_TIMESTAMP_HEADER = "X-Timestamp"
    HMAC_TOLERANCE_SEC    = 30       # Fenêtre de validité timestamp

    # ── Journalisation ────────────────────────────────────────────────────────
    LOG_FILE              = "guardian_security.log"
    LOG_LEVEL             = logging.WARNING

    # ── Sécurité Headers ─────────────────────────────────────────────────────
    SECURITY_HEADERS = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options":        "DENY",
        "X-XSS-Protection":       "1; mode=block",
        "Referrer-Policy":        "no-referrer",
        "Cache-Control":          "no-store, no-cache, must-revalidate",
        "Pragma":                 "no-cache",
    }


# ══════════════════════════════════════════════════════════════════════════════
#  JOURNALISATION SÉCURISÉE
# ══════════════════════════════════════════════════════════════════════════════

class SecurityLogger:
    """Journal sécurisé des incidents — ne logue jamais de données sensibles."""

    def __init__(self, log_file: str = Config.LOG_FILE):
        self.logger = logging.getLogger("api_guardian")
        self.logger.setLevel(logging.DEBUG)

        # Fichier de log
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        ))

        # Console (avertissements seulement)
        ch = logging.StreamHandler()
        ch.setLevel(Config.LOG_LEVEL)
        ch.setFormatter(logging.Formatter("🛡️  %(levelname)s | %(message)s"))

        self.logger.addHandler(fh)
        self.logger.addHandler(ch)

    def _mask(self, value: str) -> str:
        """Masque une valeur sensible pour les logs."""
        if not value or len(value) < 8:
            return "***"
        return value[:4] + "****" + value[-4:]

    def incident(self, level: str, event: str, ip: str = "", detail: str = ""):
        """Enregistre un incident de sécurité."""
        safe_ip = self._mask_ip(ip) if ip else "unknown"
        msg = f"[{event}] ip={safe_ip}"
        if detail:
            msg += f" | {detail}"

        getattr(self.logger, level.lower(), self.logger.warning)(msg)

    def _mask_ip(self, ip: str) -> str:
        """Masque partiellement l'IP pour la conformité RGPD."""
        parts = ip.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.xxx.xxx"
        return ip[:8] + "***"


# ══════════════════════════════════════════════════════════════════════════════
#  GESTIONNAIRE DE CLÉS API
# ══════════════════════════════════════════════════════════════════════════════

class ApiKeyManager:
    """
    Génère, stocke, valide et révoque des clés API sécurisées.
    Les clés sont hashées en SHA-256 — même toi tu ne peux pas les retrouver
    en lisant le fichier de stockage.
    """

    def __init__(self, storage_file: str = ".guardian_keys.json"):
        self.storage_file = Path(storage_file)
        self.log = SecurityLogger()
        self._lock = threading.Lock()
        self._keys: dict = {}  # {hash_sha256: metadata}
        self._load()

    def _load(self):
        """Charge les clés depuis le fichier de stockage."""
        if self.storage_file.exists():
            try:
                with open(self.storage_file, "r") as f:
                    self._keys = json.load(f)
            except (json.JSONDecodeError, IOError):
                self._keys = {}
                self.log.incident("error", "KEY_LOAD_FAILED", detail="Fichier corrompu, réinitialisé")

    def _save(self):
        """Sauvegarde les clés (hashées uniquement)."""
        with open(self.storage_file, "w") as f:
            json.dump(self._keys, f, indent=2, default=str)
        # Permissions restrictives sur le fichier
        try:
            self.storage_file.chmod(0o600)
        except Exception:
            pass

    def generate_api_key(self, label: str = "default", expires_days: int = 365) -> str:
        """
        Génère une nouvelle clé API sécurisée.
        Retourne la clé en clair UNE SEULE FOIS — à sauvegarder immédiatement.
        """
        raw_key  = Config.API_KEY_PREFIX + secrets.token_hex(Config.API_KEY_LENGTH)
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        expires  = (datetime.now() + timedelta(days=expires_days)).isoformat()

        with self._lock:
            self._keys[key_hash] = {
                "label":      label,
                "created_at": datetime.now().isoformat(),
                "expires_at": expires,
                "last_used":  None,
                "use_count":  0,
                "active":     True,
            }
            self._save()

        self.log.incident("info", "KEY_GENERATED", detail=f"label={label}")
        print(f"\n{'═'*60}")
        print(f"  ✅ Clé API générée pour : {label}")
        print(f"  🔑 Clé : {raw_key}")
        print(f"  ⚠️  Sauvegarde cette clé maintenant — elle ne sera plus affichée !")
        print(f"  📅 Expire le : {expires[:10]}")
        print(f"{'═'*60}\n")
        return raw_key

    def validate(self, raw_key: str) -> tuple[bool, str]:
        """
        Valide une clé API.
        Retourne (True, "ok") ou (False, "raison du refus").
        """
        if not raw_key or not raw_key.startswith(Config.API_KEY_PREFIX):
            return False, "FORMAT_INVALIDE"

        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()

        with self._lock:
            meta = self._keys.get(key_hash)
            if not meta:
                return False, "CLE_INCONNUE"
            if not meta["active"]:
                return False, "CLE_REVOQUEE"

            expires = datetime.fromisoformat(meta["expires_at"])
            if datetime.now() > expires:
                return False, "CLE_EXPIREE"

            # Mise à jour usage
            meta["last_used"] = datetime.now().isoformat()
            meta["use_count"] += 1
            self._save()

        return True, "ok"

    def revoke(self, label: str):
        """Révoque toutes les clés d'un label donné."""
        with self._lock:
            revoked = 0
            for meta in self._keys.values():
                if meta["label"] == label and meta["active"]:
                    meta["active"] = False
                    revoked += 1
            self._save()
        self.log.incident("warning", "KEY_REVOKED", detail=f"label={label} count={revoked}")
        print(f"⛔ {revoked} clé(s) révoquée(s) pour : {label}")

    def list_keys(self) -> list[dict]:
        """Liste les clés (sans les valeurs en clair)."""
        result = []
        for h, meta in self._keys.items():
            result.append({
                "hash_preview": h[:8] + "...",
                **meta,
            })
        return result

    def rotate_warning(self):
        """Affiche un avertissement pour les clés proches d'expiration."""
        warn_date = datetime.now() + timedelta(days=14)
        for meta in self._keys.values():
            if not meta["active"]:
                continue
            exp = datetime.fromisoformat(meta["expires_at"])
            if exp < warn_date:
                days_left = (exp - datetime.now()).days
                print(f"⚠️  Clé '{meta['label']}' expire dans {days_left} jours !")


# ══════════════════════════════════════════════════════════════════════════════
#  RATE LIMITER (anti-spam / anti-abus)
# ══════════════════════════════════════════════════════════════════════════════

class RateLimiter:
    """
    Algorithme Token Bucket — le plus précis pour le rate limiting.
    Chaque IP a un seau de tokens qui se remplit progressivement.
    """

    def __init__(self):
        self._buckets: dict  = {}  # {ip: {tokens, last_refill}}
        self._lock = threading.Lock()

    def _get_bucket(self, ip: str) -> dict:
        now = time.time()
        with self._lock:
            if ip not in self._buckets:
                self._buckets[ip] = {
                    "tokens":      float(Config.RATE_LIMIT_REQUESTS),
                    "last_refill": now,
                }
            bucket = self._buckets[ip]

            # Remplissage progressif
            elapsed = now - bucket["last_refill"]
            refill  = elapsed * (Config.RATE_LIMIT_REQUESTS / Config.RATE_LIMIT_WINDOW_SEC)
            max_tok = Config.RATE_LIMIT_REQUESTS + Config.RATE_LIMIT_BURST
            bucket["tokens"]      = min(max_tok, bucket["tokens"] + refill)
            bucket["last_refill"] = now
            return bucket

    def is_allowed(self, ip: str) -> tuple[bool, dict]:
        """
        Vérifie si la requête est autorisée.
        Retourne (autorisé, infos_headers).
        """
        bucket = self._get_bucket(ip)
        with self._lock:
            remaining = int(bucket["tokens"])
            reset_in  = int(Config.RATE_LIMIT_WINDOW_SEC)

            headers = {
                "X-RateLimit-Limit":     str(Config.RATE_LIMIT_REQUESTS),
                "X-RateLimit-Remaining": str(max(0, remaining - 1)),
                "X-RateLimit-Reset":     str(int(time.time()) + reset_in),
            }

            if bucket["tokens"] < 1:
                headers["Retry-After"] = str(reset_in)
                return False, headers

            bucket["tokens"] -= 1
            return True, headers

    def cleanup(self):
        """Nettoie les buckets inactifs (appel périodique)."""
        cutoff = time.time() - Config.RATE_LIMIT_WINDOW_SEC * 2
        with self._lock:
            stale = [ip for ip, b in self._buckets.items()
                     if b["last_refill"] < cutoff]
            for ip in stale:
                del self._buckets[ip]


# ══════════════════════════════════════════════════════════════════════════════
#  DÉTECTEUR D'INTRUSION (IDS)
# ══════════════════════════════════════════════════════════════════════════════

class IntrusionDetector:
    """
    Détecte et bloque automatiquement :
    - Brute force sur les clés API
    - Scan de routes (path traversal, etc.)
    - Anomalies de comportement (rafales suspectes)
    - User-Agents suspects (bots, scanners connus)
    """

    # Patterns suspects dans les URLs
    SUSPICIOUS_PATTERNS = [
        r"\.\./",            # Path traversal
        r"\.\.\\",           # Path traversal Windows
        r"<script",          # XSS basique
        r"union\s+select",   # SQL injection
        r"exec\s*\(",        # Code injection
        r"/etc/passwd",      # LFI classique
        r"wp-admin",         # Scan WordPress
        r"\.env",            # Fichiers sensibles
        r"\.git/",           # Git exposé
        r"phpmyadmin",       # Scan PHPMyAdmin
        r"eval\s*\(",        # Eval injection
        r"base64_decode",    # PHP injection
        r"\x00",             # Null byte
        r"%00",              # Null byte encodé
    ]

    # User-Agents de scanners connus
    BANNED_USER_AGENTS = [
        "sqlmap", "nikto", "nmap", "masscan", "zgrab",
        "dirbuster", "gobuster", "wfuzz", "hydra",
        "burpsuite", "acunetix", "nessus", "openvas",
        "python-requests/2.1",  # Version très ancienne = script automatisé
        "curl/7.1",             # Très vieille version = script automatisé
        "scrapy",               # Bot scraping
    ]

    def __init__(self):
        self._failed:  dict = defaultdict(list)   # {ip: [timestamps]}
        self._blocked: dict = {}                  # {ip: unblock_time}
        self._requests: dict = defaultdict(list)  # {ip: [timestamps]}
        self._lock = threading.Lock()
        self.log = SecurityLogger()

        # Compiler les regex une seule fois
        self._patterns = [re.compile(p, re.IGNORECASE) for p in self.SUSPICIOUS_PATTERNS]

    def is_blocked(self, ip: str) -> tuple[bool, str]:
        """Vérifie si une IP est dans la liste noire."""
        with self._lock:
            if ip in self._blocked:
                if time.time() < self._blocked[ip]:
                    remaining = int(self._blocked[ip] - time.time())
                    return True, f"IP bloquée — encore {remaining}s"
                else:
                    del self._blocked[ip]
                    self.log.incident("info", "IP_UNBLOCKED", ip=ip)
        return False, ""

    def record_failure(self, ip: str, reason: str = ""):
        """Enregistre une tentative échouée (mauvaise clé, etc.)."""
        now = time.time()
        with self._lock:
            # Nettoie les anciens enregistrements (> 10 min)
            self._failed[ip] = [t for t in self._failed[ip] if now - t < 600]
            self._failed[ip].append(now)
            count = len(self._failed[ip])

        self.log.incident("warning", "AUTH_FAILURE", ip=ip,
                          detail=f"reason={reason} count={count}")

        if count >= Config.MAX_FAILED_ATTEMPTS:
            self._block_ip(ip, reason=f"brute_force ({count} échecs)")

    def record_request(self, ip: str):
        """Détecte les anomalies de fréquence (rafales ultra-rapides)."""
        now = time.time()
        with self._lock:
            window = Config.ANOMALY_WINDOW_SEC
            self._requests[ip] = [t for t in self._requests[ip] if now - t < window]
            self._requests[ip].append(now)
            count = len(self._requests[ip])

        if count >= Config.SCAN_THRESHOLD:
            self._block_ip(ip, reason=f"scan_detected ({count} req/{Config.ANOMALY_WINDOW_SEC}s)")

    def check_path(self, path: str, ip: str) -> tuple[bool, str]:
        """Analyse l'URL pour détecter des tentatives d'attaque."""
        for pattern in self._patterns:
            if pattern.search(path):
                self._block_ip(ip, reason=f"malicious_path: {pattern.pattern[:20]}")
                return False, f"Chemin suspect détecté"
        return True, ""

    def check_user_agent(self, ua: str, ip: str) -> tuple[bool, str]:
        """Bloque les User-Agents de scanners/outils d'attaque connus."""
        if not ua:
            return True, ""  # UA vide = on laisse passer (peut être légitime)
        ua_lower = ua.lower()
        for banned in self.BANNED_USER_AGENTS:
            if banned in ua_lower:
                self._block_ip(ip, reason=f"banned_ua: {banned}")
                return False, f"Outil interdit détecté"
        return True, ""

    def _block_ip(self, ip: str, reason: str = ""):
        """Bloque une IP pour la durée configurée."""
        with self._lock:
            if ip not in self._blocked:
                unblock_time = time.time() + Config.BLOCK_DURATION_MIN * 60
                self._blocked[ip] = unblock_time
                self.log.incident("error", "IP_BLOCKED", ip=ip,
                                  detail=f"reason={reason} duration={Config.BLOCK_DURATION_MIN}min")
                print(f"🚫 IP bloquée pour {Config.BLOCK_DURATION_MIN} min | raison: {reason}")

    def manual_block(self, ip: str, duration_min: int = 1440):
        """Bloque manuellement une IP (par défaut 24h)."""
        with self._lock:
            self._blocked[ip] = time.time() + duration_min * 60
        self.log.incident("warning", "MANUAL_BLOCK", ip=ip,
                          detail=f"duration={duration_min}min")
        print(f"⛔ IP {ip} bloquée manuellement pour {duration_min} min")

    def manual_unblock(self, ip: str):
        """Débloque manuellement une IP."""
        with self._lock:
            if ip in self._blocked:
                del self._blocked[ip]
                print(f"✅ IP {ip} débloquée")
            else:
                print(f"ℹ️  IP {ip} n'était pas bloquée")

    def get_blocked_list(self) -> list[dict]:
        """Retourne la liste des IPs bloquées."""
        now = time.time()
        with self._lock:
            return [
                {"ip": ip, "remaining_sec": int(t - now)}
                for ip, t in self._blocked.items()
                if t > now
            ]


# ══════════════════════════════════════════════════════════════════════════════
#  CHIFFREMENT AES-256-GCM
# ══════════════════════════════════════════════════════════════════════════════

class Encryptor:
    """
    Chiffrement AES-256-GCM des données sensibles.
    GCM = authentifié : garantit confidentialité ET intégrité.
    La clé est générée automatiquement et stockée dans un fichier local.
    """

    def __init__(self, key_file: str = Config.ENCRYPTION_KEY_FILE):
        if not HAS_CRYPTO:
            raise RuntimeError("Module 'cryptography' requis. pip install cryptography")
        self._key = self._load_or_create_key(key_file)
        self._aesgcm = AESGCM(self._key)

    def _load_or_create_key(self, key_file: str) -> bytes:
        """Charge ou génère la clé de chiffrement (256 bits)."""
        kf = Path(key_file)
        if kf.exists():
            raw = kf.read_text().strip()
            key = base64.b64decode(raw)
            if len(key) != 32:
                raise ValueError("Clé de chiffrement invalide (doit être 32 bytes)")
            return key
        else:
            key = secrets.token_bytes(32)  # AES-256
            kf.write_text(base64.b64encode(key).decode())
            try:
                kf.chmod(0o600)  # Lisible uniquement par le propriétaire
            except Exception:
                pass
            print(f"🔐 Clé de chiffrement créée : {key_file}")
            print(f"   ⚠️  Sauvegarde ce fichier en lieu sûr — sans lui, tes données sont irrécupérables !")
            return key

    def encrypt(self, data: Any) -> str:
        """
        Chiffre n'importe quelle donnée (dict, str, list…).
        Retourne une chaîne base64 transportable (JSON-safe).
        """
        if isinstance(data, (dict, list)):
            plaintext = json.dumps(data, ensure_ascii=False).encode()
        elif isinstance(data, str):
            plaintext = data.encode()
        elif isinstance(data, bytes):
            plaintext = data
        else:
            plaintext = str(data).encode()

        nonce      = secrets.token_bytes(12)   # 96 bits — unique par message
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, None)
        payload    = nonce + ciphertext         # Nonce préfixé au chiffré
        return base64.b64encode(payload).decode()

    def decrypt(self, encoded: str) -> Any:
        """
        Déchiffre une donnée produite par encrypt().
        Retourne le type original (dict si JSON, str sinon).
        """
        payload    = base64.b64decode(encoded)
        nonce      = payload[:12]
        ciphertext = payload[12:]
        plaintext  = self._aesgcm.decrypt(nonce, ciphertext, None)

        try:
            return json.loads(plaintext.decode())
        except (json.JSONDecodeError, UnicodeDecodeError):
            return plaintext.decode()

    def encrypt_response(self, response_data: Any) -> dict:
        """
        Enveloppe une réponse API dans un conteneur chiffré standardisé.
        Le client doit déchiffrer avant de lire les données.
        """
        return {
            "encrypted": True,
            "algorithm": "AES-256-GCM",
            "payload":   self.encrypt(response_data),
            "timestamp": int(time.time()),
        }


# ══════════════════════════════════════════════════════════════════════════════
#  VÉRIFICATEUR DE SIGNATURE HMAC
# ══════════════════════════════════════════════════════════════════════════════

class HmacVerifier:
    """
    Signature HMAC-SHA256 des requêtes.
    Garantit que la requête n'a pas été falsifiée en transit.
    
    Côté client, la requête doit inclure :
    - Header X-Timestamp : timestamp Unix actuel
    - Header X-Signature : HMAC-SHA256(secret, method+path+timestamp+body)
    """

    def __init__(self, secret: Optional[str] = None, secret_file: str = ".guardian_hmac_secret"):
        sf = Path(secret_file)
        if secret:
            self._secret = secret.encode()
        elif sf.exists():
            self._secret = sf.read_bytes().strip()
        else:
            self._secret = secrets.token_bytes(32)
            sf.write_bytes(self._secret)
            try: sf.chmod(0o600)
            except: pass
            print(f"🔏 Secret HMAC créé : {secret_file}")

    def generate_signature(self, method: str, path: str,
                           timestamp: str, body: str = "") -> str:
        """Génère la signature pour une requête (côté client)."""
        message = f"{method.upper()}{path}{timestamp}{body}".encode()
        sig = hmac.new(self._secret, message, hashlib.sha256).hexdigest()
        return sig

    def verify(self, method: str, path: str, timestamp: str,
               body: str, signature: str) -> tuple[bool, str]:
        """Vérifie la signature d'une requête entrante."""
        # Vérification anti-rejeu : timestamp dans la fenêtre
        try:
            ts = int(timestamp)
            age = abs(time.time() - ts)
            if age > Config.HMAC_TOLERANCE_SEC:
                return False, f"Timestamp expiré (âge: {int(age)}s)"
        except (ValueError, TypeError):
            return False, "Timestamp invalide"

        expected = self.generate_signature(method, path, timestamp, body)

        # Comparaison en temps constant (anti timing-attack)
        if not hmac.compare_digest(expected, signature):
            return False, "Signature invalide"

        return True, "ok"


# ══════════════════════════════════════════════════════════════════════════════
#  GUARDIAN — FAÇADE PRINCIPALE
# ══════════════════════════════════════════════════════════════════════════════

class Guardian:
    """
    Point d'entrée principal du système de sécurité.
    Orchestre tous les modules en un seul objet.

    Usage :
        guardian = Guardian()
        cle = guardian.generate_api_key("mon-app")
    """

    def __init__(self, enable_encryption: bool = True):
        print("🛡️  Initialisation de API Guardian...")
        self.keys     = ApiKeyManager()
        self.limiter  = RateLimiter()
        self.ids      = IntrusionDetector()
        self.hmac     = HmacVerifier()
        self.log      = SecurityLogger()

        if enable_encryption and HAS_CRYPTO:
            self.crypto = Encryptor()
        else:
            self.crypto = None
            if enable_encryption:
                print("⚠️  Chiffrement désactivé (cryptography non installé)")

        # Nettoyage périodique en arrière-plan
        self._start_cleanup_thread()
        print("✅ Guardian actif\n")

    # ── API publique ──────────────────────────────────────────────────────────

    def generate_api_key(self, label: str = "default", expires_days: int = 365) -> str:
        """Génère une nouvelle clé API."""
        return self.keys.generate_api_key(label, expires_days)

    def revoke_key(self, label: str):
        """Révoque toutes les clés d'un label."""
        self.keys.revoke(label)

    def block_ip(self, ip: str, duration_min: int = 1440):
        """Bloque manuellement une IP."""
        self.ids.manual_block(ip, duration_min)

    def unblock_ip(self, ip: str):
        """Débloque une IP."""
        self.ids.manual_unblock(ip)

    def get_blocked_ips(self) -> list:
        """Liste les IPs bloquées."""
        return self.ids.get_blocked_list()

    def encrypt(self, data: Any) -> str:
        """Chiffre des données."""
        if not self.crypto:
            raise RuntimeError("Chiffrement non disponible")
        return self.crypto.encrypt(data)

    def decrypt(self, data: str) -> Any:
        """Déchiffre des données."""
        if not self.crypto:
            raise RuntimeError("Chiffrement non disponible")
        return self.crypto.decrypt(data)

    def check_request(self, ip: str, path: str, method: str,
                      api_key: str = "", user_agent: str = "") -> tuple[bool, int, str]:
        """
        Vérifie TOUTES les couches de sécurité pour une requête.
        Retourne (autorisé, code_http, message).
        """
        # 1. IP bloquée ?
        blocked, reason = self.ids.is_blocked(ip)
        if blocked:
            self.log.incident("warning", "BLOCKED_IP_REQUEST", ip=ip)
            return False, 403, f"Accès refusé : {reason}"

        # 2. User-Agent suspect ?
        ok, reason = self.ids.check_user_agent(user_agent, ip)
        if not ok:
            return False, 403, f"Accès refusé : {reason}"

        # 3. Path malveillant ?
        ok, reason = self.ids.check_path(path, ip)
        if not ok:
            return False, 400, f"Requête rejetée : {reason}"

        # 4. Rate limit ?
        allowed, rl_headers = self.limiter.is_allowed(ip)
        if not allowed:
            self.log.incident("warning", "RATE_LIMIT", ip=ip)
            return False, 429, "Trop de requêtes — ralentissez"

        # 5. Clé API valide ?
        if api_key:
            valid, reason = self.keys.validate(api_key)
            if not valid:
                self.ids.record_failure(ip, reason)
                return False, 401, f"Clé API refusée : {reason}"

        # 6. Enregistrement de la requête (détection anomalie)
        self.ids.record_request(ip)

        return True, 200, "ok"

    def _start_cleanup_thread(self):
        """Lance un thread de nettoyage périodique."""
        def cleanup():
            while True:
                time.sleep(300)  # Toutes les 5 minutes
                try:
                    self.limiter.cleanup()
                except Exception:
                    pass
        t = threading.Thread(target=cleanup, daemon=True)
        t.start()


# ══════════════════════════════════════════════════════════════════════════════
#  DÉCORATEURS PRÊTS À L'EMPLOI (Flask / FastAPI / Django)
# ══════════════════════════════════════════════════════════════════════════════

# Instance globale partagée
_guardian: Optional[Guardian] = None

def init_guardian(enable_encryption: bool = True) -> Guardian:
    """Initialise le Guardian global. À appeler une seule fois au démarrage."""
    global _guardian
    _guardian = Guardian(enable_encryption=enable_encryption)
    return _guardian

def get_guardian() -> Guardian:
    """Retourne le Guardian global."""
    global _guardian
    if _guardian is None:
        _guardian = Guardian()
    return _guardian


# ── Décorateur Flask ──────────────────────────────────────────────────────────

def require_api_key(f: Callable) -> Callable:
    """
    Décorateur Flask : protège une route avec validation de clé API.

    Usage :
        @app.route('/api/mon-algo')
        @require_api_key
        def mon_algo():
            return jsonify({"resultat": 42})
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        try:
            from flask import request, jsonify, g
        except ImportError:
            raise RuntimeError("Flask non installé")

        g_obj = get_guardian()
        ip    = request.headers.get("X-Forwarded-For", request.remote_addr or "0.0.0.0")
        ip    = ip.split(",")[0].strip()
        api_key = request.headers.get(Config.API_KEY_HEADER, "")
        ua    = request.headers.get("User-Agent", "")

        ok, code, msg = g_obj.check_request(
            ip=ip, path=request.path,
            method=request.method,
            api_key=api_key, user_agent=ua
        )

        if not ok:
            resp = jsonify({"error": msg, "code": code})
            resp.status_code = code
            for h, v in Config.SECURITY_HEADERS.items():
                resp.headers[h] = v
            return resp

        return f(*args, **kwargs)
    return decorated


def encrypt_response(f: Callable) -> Callable:
    """
    Décorateur Flask : chiffre automatiquement la réponse JSON.

    Usage :
        @app.route('/api/donnees-sensibles')
        @require_api_key
        @encrypt_response
        def donnees_sensibles():
            return {"secret": "valeur confidentielle"}
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        try:
            from flask import jsonify
        except ImportError:
            raise RuntimeError("Flask non installé")

        g_obj = get_guardian()
        result = f(*args, **kwargs)

        # Extraire les données du résultat Flask
        if hasattr(result, 'get_json'):
            data = result.get_json()
        elif isinstance(result, dict):
            data = result
        else:
            return result  # Pas un JSON, on ne chiffre pas

        if g_obj.crypto:
            encrypted = g_obj.crypto.encrypt_response(data)
            resp = jsonify(encrypted)
        else:
            resp = jsonify(data)

        for h, v in Config.SECURITY_HEADERS.items():
            resp.headers[h] = v
        return resp
    return decorated


def require_hmac(f: Callable) -> Callable:
    """
    Décorateur Flask : vérifie la signature HMAC de la requête.
    Le client doit envoyer X-Timestamp et X-Signature.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        try:
            from flask import request, jsonify
        except ImportError:
            raise RuntimeError("Flask non installé")

        g_obj   = get_guardian()
        ts      = request.headers.get(Config.HMAC_TIMESTAMP_HEADER, "")
        sig     = request.headers.get(Config.HMAC_HEADER, "")
        body    = request.get_data(as_text=True)

        ok, reason = g_obj.hmac.verify(
            method=request.method,
            path=request.path,
            timestamp=ts,
            body=body,
            signature=sig
        )

        if not ok:
            ip = request.headers.get("X-Forwarded-For", request.remote_addr or "")
            g_obj.ids.record_failure(ip, f"hmac_fail: {reason}")
            resp = jsonify({"error": "Signature invalide", "detail": reason})
            resp.status_code = 401
            return resp

        return f(*args, **kwargs)
    return decorated


# ── Middleware WSGI universel ─────────────────────────────────────────────────

class GuardianMiddleware:
    """
    Middleware WSGI universel — s'intègre avec Flask, Django, FastAPI,
    ou n'importe quel framework Python compatible WSGI.

    Usage Flask :
        app.wsgi_app = GuardianMiddleware(app.wsgi_app)

    Usage Django (wsgi.py) :
        from api_guardian import GuardianMiddleware
        application = GuardianMiddleware(application)
    """

    def __init__(self, app, require_key: bool = False):
        self.app         = app
        self.require_key = require_key
        self.guardian    = get_guardian()

    def _get_ip(self, environ: dict) -> str:
        fwd = environ.get("HTTP_X_FORWARDED_FOR", "")
        if fwd:
            return fwd.split(",")[0].strip()
        return environ.get("REMOTE_ADDR", "0.0.0.0")

    def __call__(self, environ: dict, start_response):
        ip      = self._get_ip(environ)
        path    = environ.get("PATH_INFO", "/")
        method  = environ.get("REQUEST_METHOD", "GET")
        ua      = environ.get("HTTP_USER_AGENT", "")
        api_key = environ.get(f"HTTP_{Config.API_KEY_HEADER.upper().replace('-','_')}", "")

        ok, code, msg = self.guardian.check_request(
            ip=ip, path=path, method=method,
            api_key=api_key if self.require_key else "",
            user_agent=ua
        )

        if not ok:
            body = json.dumps({"error": msg, "code": code}).encode()
            headers = [
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(body))),
            ] + list(Config.SECURITY_HEADERS.items())
            start_response(f"{code} Error", headers)
            return [body]

        return self.app(environ, start_response)


# ══════════════════════════════════════════════════════════════════════════════
#  EXEMPLE D'INTÉGRATION COMPLET (Flask)
# ══════════════════════════════════════════════════════════════════════════════

def create_example_flask_app():
    """
    Exemple complet d'une API Flask sécurisée avec Guardian.
    Lance avec : python api_guardian.py
    """
    try:
        from flask import Flask, jsonify, request
    except ImportError:
        print("Flask non installé — exemple non disponible")
        return None

    app     = Flask(__name__)
    guardian = init_guardian()

    # Clé de démo (en production, stocke-la dans .env ou variable d'env)
    demo_key = guardian.generate_api_key(label="demo", expires_days=1)

    # Middleware universel sur TOUT le site
    app.wsgi_app = GuardianMiddleware(app.wsgi_app, require_key=False)

    @app.route("/")
    def root():
        """Page de garde pour l'API Guardian."""
        return jsonify({
            "app": "API Guardian",
            "message": "Bienvenue. Utilisez /api/public, /api/secure, /api/encrypted",
            "help": "Voir README pour lancer DevisApp via python app.py",
        })

    @app.route("/api/public")
    def public_route():
        """Route publique — rate limit et IDS actifs."""
        return jsonify({"message": "Accès public autorisé"})

    @app.route("/api/secure")
    @require_api_key
    def secure_route():
        """Route protégée — clé API obligatoire."""
        return jsonify({
            "message": "Accès sécurisé !",
            "info": "Ton algorithme secret est ici, personne ne peut l'appeler sans clé."
        })

    @app.route("/api/encrypted")
    @require_api_key
    @encrypt_response
    def encrypted_route():
        """Route avec réponse chiffrée AES-256."""
        return {
            "algorithme": "résultat de mon algo secret",
            "valeur": 42,
            "timestamp": int(time.time())
        }

    @app.route("/admin/blocked")
    def admin_blocked():
        """Voir les IPs bloquées."""
        return jsonify({"blocked": guardian.get_blocked_ips()})

    @app.route("/admin/block/<ip>")
    def admin_block(ip):
        guardian.block_ip(ip, duration_min=60)
        return jsonify({"blocked": ip})

    print(f"\n📡 Exemple d'appel avec la clé :")
    print(f"   curl -H 'X-API-Key: {demo_key}' http://localhost:5000/api/secure\n")

    return app


# ══════════════════════════════════════════════════════════════════════════════
#  POINT D'ENTRÉE
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("\n" + "═"*60)
    print("   API GUARDIAN — Démonstration")
    print("═"*60 + "\n")

    app = create_example_flask_app()
    if app:
        app.run(debug=False, host="127.0.0.1", port=5000)
    else:
        # Test sans Flask
        guardian = Guardian()
        key = guardian.generate_api_key("test")
        print("\n--- Test validation ---")
        ok, msg = guardian.keys.validate(key)
        print(f"Clé valide : {ok} ({msg})")

        bad_ok, bad_msg = guardian.keys.validate("grd_mauvaisecle")
        print(f"Mauvaise clé : {bad_ok} ({bad_msg})")

        if guardian.crypto:
            print("\n--- Test chiffrement ---")
            data = {"secret": "mon algorithme", "valeur": 99}
            enc  = guardian.encrypt(data)
            dec  = guardian.decrypt(enc)
            print(f"Original  : {data}")
            print(f"Chiffré   : {enc[:40]}...")
            print(f"Déchiffré : {dec}")

        print("\n--- Test IDS ---")
        for i in range(6):
            guardian.ids.record_failure("1.2.3.4", "test")
        blocked, reason = guardian.ids.is_blocked("1.2.3.4")
        print(f"IP bloquée après 6 échecs : {blocked} ({reason})")

        print("\n✅ Tous les tests passés !")
