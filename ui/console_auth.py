"""Local console authentication; not enterprise IAM. No default passwords."""
import hashlib
import hmac
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

ROLES = {'analyste': 'SOC_ANALYST', 'admin-securite': 'SECURITY_ADMIN', 'auditeur': 'AUDITOR'}
ACTORS = {'SOC_ANALYST':'analyst-demo','SECURITY_ADMIN':'admin-demo','AUDITOR':'auditor-demo'}
ITERATIONS = 600_000
SESSION_TTL = 3600

@dataclass(frozen=True)
class Principal:
    username: str
    role: str
    revision: int
    expires: float
    token: str


def password_ok(password):
    return isinstance(password,str) and 12 <= len(password) <= 128


def token_digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()

def derive(password,salt):
    return hashlib.pbkdf2_hmac('sha256',password.encode('utf-8'),salt,ITERATIONS)

class AuthStore:
    def __init__(self,path):
        self.path=Path(path)

    def connect(self):
        conn=sqlite3.connect(self.path,timeout=10)
        conn.row_factory=sqlite3.Row
        return conn

    def initialize(self,passwords):
        if set(passwords)!=set(ROLES) or not all(password_ok(p) for p in passwords.values()):
            raise ValueError('Three passwords of 12–128 characters required.')
        if len(set(passwords.values()))!=3: raise ValueError('Use different passwords.')
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with closing(self.connect()) as c, c:
            c.execute('CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, salt BLOB NOT NULL, verifier BLOB NOT NULL, revision INTEGER NOT NULL, failures INTEGER NOT NULL, locked_until REAL NOT NULL)')
            c.execute('CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, revision INTEGER NOT NULL, expires REAL NOT NULL)')
            c.execute('CREATE TABLE IF NOT EXISTS auth_events (seq INTEGER PRIMARY KEY, timestamp REAL NOT NULL, username TEXT NOT NULL, event TEXT NOT NULL)')
            c.execute('BEGIN IMMEDIATE')
            if c.execute('SELECT COUNT(*) FROM users').fetchone()[0]:
                raise FileExistsError('Accounts already configured; no overwrite.')
            for u,p in passwords.items():
                salt=secrets.token_bytes(32)
                c.execute('INSERT INTO users VALUES (?,?,?,1,0,0)',(u,salt,derive(p,salt)))

    def login(self,username,password):
        if not self.path.is_file(): return None
        if not isinstance(username,str) or not isinstance(password,str) or len(username)>64 or len(password)>128: return None
        u=username.strip().lower(); now=time.time()
        with closing(self.connect()) as c, c:
            c.execute('BEGIN IMMEDIATE')
            r=c.execute('SELECT * FROM users WHERE username=?',(u,)).fetchone()
            if r is None or u not in ROLES:
                derive(password,b'\x00'*32); return None
            if now<r['locked_until']:
                c.execute('INSERT INTO auth_events(timestamp,username,event) VALUES (?,?,?)',(now,u,'LOGIN_LOCKED')); return None
            if not hmac.compare_digest(derive(password,r['salt']),r['verifier']):
                n=r['failures']+1
                c.execute('UPDATE users SET failures=?,locked_until=? WHERE username=?',(0 if n>=5 else n,now+60 if n>=5 else 0,u))
                c.execute('INSERT INTO auth_events(timestamp,username,event) VALUES (?,?,?)',(now,u,'LOGIN_DENIED')); return None
            c.execute('UPDATE users SET failures=0,locked_until=0 WHERE username=?',(u,))
            token=secrets.token_urlsafe(32); expires=now+SESSION_TTL
            c.execute('DELETE FROM sessions WHERE expires<=?',(now,))
            c.execute('INSERT INTO sessions VALUES (?,?,?,?)',(token_digest(token),u,r['revision'],expires))
            c.execute('INSERT INTO auth_events(timestamp,username,event) VALUES (?,?,?)',(now,u,'LOGIN_GRANTED'))
            return Principal(u,ROLES[u],r['revision'],expires,token)

    def _require_connection(self,c,p,*roles):
        # Verify the principal and the stored session inside the caller's transaction.
        now=time.time()
        if (not isinstance(p,Principal) or p.username not in ROLES
                or ROLES[p.username]!=p.role or now>=p.expires):
            raise PermissionError('Session invalide ou expirée.')
        if not isinstance(p.token,str) or not p.token.isascii() or not 1<=len(p.token)<=128:
            raise PermissionError('Session invalide.')
        r=c.execute('SELECT u.*,s.expires AS session_expires FROM users u JOIN sessions s ON s.username=u.username AND s.revision=u.revision WHERE u.username=? AND s.token_hash=?',(p.username,token_digest(p.token))).fetchone()
        if not r or r['revision']!=p.revision or now>=r['session_expires'] or (roles and p.role not in roles):
            raise PermissionError('Accès non autorisé.')
        return r

    def require(self,p,*roles):
        if not self.path.is_file():
            raise PermissionError('Session invalide ou expirée.')
        with closing(self.connect()) as c:
            self._require_connection(c,p,*roles)
        return ACTORS[p.role]

    def logout(self,p):
        self.require(p)
        with closing(self.connect()) as c,c:
            c.execute('DELETE FROM sessions WHERE token_hash=?',(token_digest(p.token),))
            c.execute('INSERT INTO auth_events(timestamp,username,event) VALUES (?,?,?)',(time.time(),p.username,'LOGOUT'))

    def events(self,p):
        self.require(p,'SOC_ANALYST','SECURITY_ADMIN','AUDITOR')
        with closing(self.connect()) as c:
            return [dict(r) for r in c.execute('SELECT seq,timestamp,username,event FROM auth_events ORDER BY seq DESC LIMIT 500')]

    def accounts(self,p):
        self.require(p,'SECURITY_ADMIN')
        with closing(self.connect()) as c:
            return [{'Compte':r['username'],'Rôle':ROLES[r['username']],'Statut':'Verrouillé temporairement' if r['locked_until']>time.time() else 'Actif'} for r in c.execute('SELECT username,locked_until FROM users ORDER BY username')]

    def reset_password(self,p,target,new_password,current_password):
        """Retired delegated-reset API. Never changes credentials or sessions."""
        if not self.path.is_file():
            raise PermissionError('Session invalide.')
        with closing(self.connect()) as c,c:
            c.execute('BEGIN IMMEDIATE')
            self._require_connection(c,p)
            c.execute('INSERT INTO auth_events(timestamp,username,event) VALUES (?,?,?)',
                      (time.time(),p.username,'DELEGATED_RESET_DENIED'))
        raise PermissionError('La réinitialisation déléguée est désactivée. Utilisez Mon compte.')

    def change_password(self,p,current_password,new_password):
        """Change only the verified session owner's secret; revoke all its sessions."""
        if not self.path.is_file():
            raise PermissionError('Session invalide.')
        if not isinstance(current_password,str) or not 1<=len(current_password)<=128:
            raise ValueError('Mot de passe actuel invalide.')
        if not password_ok(new_password):
            raise ValueError('Mot de passe de 12 à 128 caractères requis.')
        denied=False
        with closing(self.connect()) as c,c:
            c.execute('BEGIN IMMEDIATE')
            r=self._require_connection(c,p)
            now=time.time()
            if now<r['locked_until']:
                denied=True
                event='PASSWORD_CHANGE_LOCKED'
            elif not hmac.compare_digest(derive(current_password,r['salt']),r['verifier']):
                n=r['failures']+1
                c.execute('UPDATE users SET failures=?,locked_until=? WHERE username=?',
                          (0 if n>=5 else n,now+60 if n>=5 else 0,p.username))
                denied=True
                event='PASSWORD_CHANGE_DENIED'
            else:
                if current_password==new_password:
                    raise ValueError('Le nouveau mot de passe doit être différent.')
                salt=secrets.token_bytes(32)
                verifier=derive(new_password,salt)
                # Recheck validity after the costly KDF, before committing.
                self._require_connection(c,p)
                c.execute('UPDATE users SET salt=?,verifier=?,revision=revision+1,failures=0,locked_until=0 WHERE username=?',
                          (salt,verifier,p.username))
                c.execute('DELETE FROM sessions WHERE username=?',(p.username,))
                event='PASSWORD_CHANGED'
            c.execute('INSERT INTO auth_events(timestamp,username,event) VALUES (?,?,?)',(time.time(),p.username,event))
        # A failed password attempt is committed before reporting the refusal.
        if denied:
            raise PermissionError('Mot de passe actuel incorrect ou compte temporairement verrouillé.')
