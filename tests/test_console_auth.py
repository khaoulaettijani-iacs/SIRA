from dataclasses import replace
import sqlite3
import pytest
from ui.console_auth import AuthStore,ROLES

@pytest.fixture
def auth(tmp_path):
    a=AuthStore(tmp_path/'auth.db')
    passwords={u:'Test-only-long-'+u for u in ROLES}
    a.initialize(passwords)
    return a,passwords

def test_passwords_hashed_and_login(auth):
    a,pw=auth
    p=a.login('analyste',pw['analyste'])
    assert p.role=='SOC_ANALYST' and a.require(p,'SOC_ANALYST')=='analyst-demo'
    with sqlite3.connect(a.path) as c:
        r=c.execute('SELECT salt,verifier FROM users WHERE username=?',('analyste',)).fetchone()
    assert len(r[0])==len(r[1])==32 and pw['analyste'].encode()!=r[1]
    assert a.login('analyste','incorrect') is None
    assert a.login('inconnu','incorrect') is None

def test_role_and_session_checks(auth):
    a,pw=auth; p=a.login('auditeur',pw['auditeur'])
    with pytest.raises(PermissionError): a.require(p,'SOC_ANALYST')
    with pytest.raises(PermissionError): a.require(replace(p,role='SOC_ANALYST'))
    with pytest.raises(PermissionError): a.require(replace(p,username='analyste',role='SOC_ANALYST'))
    with pytest.raises(PermissionError): a.require(replace(p,expires=0))
    with pytest.raises(PermissionError): a.accounts(p)
    a.logout(p)
    with pytest.raises(PermissionError): a.require(p)

def test_change_revokes_sessions(auth):
    a,pw=auth; analyst=a.login('analyste',pw['analyste']); admin=a.login('admin-securite',pw['admin-securite'])
    with pytest.raises(PermissionError): a.reset_password(analyst,'auditeur','A-new-long-password',pw['analyste'])
    with pytest.raises(PermissionError): a.reset_password(admin,'analyste','A-new-long-password',pw['admin-securite'])
    a.change_password(analyst,pw['analyste'],'A-new-long-password')
    with pytest.raises(PermissionError): a.require(analyst)
    assert a.login('analyste',pw['analyste']) is None
    assert a.login('analyste','A-new-long-password') is not None
    assert a.require(admin,'SECURITY_ADMIN')=='admin-demo'

def test_lockout_and_no_reinitialize(auth):
    a,pw=auth
    for _ in range(5): assert a.login('auditeur','incorrect') is None
    assert a.login('auditeur',pw['auditeur']) is None
    with pytest.raises(FileExistsError): a.initialize(pw)
