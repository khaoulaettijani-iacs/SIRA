"""Local account separation and atomic self-service rotation."""
from dataclasses import replace
import sqlite3
import pytest
from ui.console_auth import AuthStore, ROLES

@pytest.fixture
def auth(tmp_path):
    store = AuthStore(tmp_path / 'auth.db')
    passwords = {u: 'Test-only-initial-' + u for u in ROLES}
    store.initialize(passwords)
    return store, passwords


def credentials(store):
    with sqlite3.connect(store.path) as conn:
        return conn.execute('SELECT username,salt,verifier,revision FROM users ORDER BY username').fetchall()


@pytest.mark.parametrize('username', tuple(ROLES))
def test_self_change_only_owner_and_revoke_all_own_sessions(auth, username):
    store, passwords = auth
    sessions = {u: store.login(u, pw) for u,pw in passwords.items()}
    second = store.login(username, passwords[username])
    before = {r[0]:r[1:] for r in credentials(store)}
    new = 'Test-only-rotation-' + username
    store.change_password(sessions[username], passwords[username], new)
    after = {r[0]:r[1:] for r in credentials(store)}
    assert after[username][0] != before[username][0]
    assert after[username][1] != before[username][1]
    assert after[username][2] == before[username][2] + 1
    for u in ROLES:
        if u != username:
            assert after[u] == before[u]
            store.require(sessions[u])
    for p in (sessions[username], second):
        with pytest.raises(PermissionError):
            store.require(p)
    assert store.login(username, passwords[username]) is None
    p = store.login(username, new)
    assert p is not None and p.role == ROLES[username]
    assert sum(e['event']=='PASSWORD_CHANGED' and e['username']==username for e in store.events(p)) == 1
    assert all(new not in str(e) and passwords[username] not in str(e) for e in store.events(p))


def test_admin_delegated_reset_refused_without_changes(auth):
    store, passwords = auth
    admin = store.login('admin-securite', passwords['admin-securite'])
    analyst = store.login('analyste', passwords['analyste'])
    before = credentials(store)
    with pytest.raises(PermissionError):
        store.reset_password(admin, 'analyste', 'Test-only-other-secret', passwords['admin-securite'])
    assert credentials(store) == before
    store.require(admin)
    store.require(analyst)
    assert any(e['event']=='DELEGATED_RESET_DENIED' and e['username']=='admin-securite' for e in store.events(admin))
    assert store.login('analyste', passwords['analyste']) is not None


def test_wrong_current_password_and_unchanged_credentials(auth):
    store, passwords = auth
    p = store.login('analyste', passwords['analyste'])
    before = credentials(store)
    with pytest.raises(PermissionError):
        store.change_password(p, 'wrong-current', 'Test-only-new-secret')
    assert credentials(store) == before
    store.require(p)
    assert any(e['event']=='PASSWORD_CHANGE_DENIED' and e['username']=='analyste' for e in store.events(p))
    assert not any(e['event']=='PASSWORD_CHANGED' for e in store.events(p))


def test_change_attempts_share_lockout(auth):
    store, passwords = auth
    p = store.login('analyste', passwords['analyste'])
    before = credentials(store)
    for _ in range(5):
        with pytest.raises(PermissionError):
            store.change_password(p, 'wrong-current', 'Test-only-new-secret')
    with pytest.raises(PermissionError):
        store.change_password(p, passwords['analyste'], 'Test-only-new-secret')
    assert credentials(store) == before
    assert store.login('analyste', passwords['analyste']) is None
    assert any(e['event']=='PASSWORD_CHANGE_LOCKED' for e in store.events(p))


def test_revoked_or_mismatched_session_cannot_rotate(auth):
    store, passwords = auth
    p = store.login('admin-securite', passwords['admin-securite'])
    before = credentials(store)
    with pytest.raises(PermissionError):
        store.change_password(replace(p, username='analyste', role='SOC_ANALYST'), passwords['analyste'], 'Test-only-new-secret')
    store.logout(p)
    with pytest.raises(PermissionError):
        store.change_password(p, passwords['admin-securite'], 'Test-only-new-secret')
    assert credentials(store) == before


def test_password_change_audit_failure_rolls_back(auth):
    store, passwords = auth
    p = store.login('analyste', passwords['analyste'])
    before = credentials(store)
    # Local test fixture simulates a failed journal write, not an audit bypass.
    with sqlite3.connect(store.path) as conn:
        conn.execute("CREATE TRIGGER test_fail_auth_write BEFORE INSERT ON auth_events WHEN NEW.event='PASSWORD_CHANGED' BEGIN SELECT RAISE(ABORT,'test audit failure'); END")
    with pytest.raises(sqlite3.DatabaseError):
        store.change_password(p, passwords['analyste'], 'Test-only-new-secret')
    assert credentials(store) == before
    store.require(p)
    assert not any(e['event']=='PASSWORD_CHANGED' for e in store.events(p))
    assert store.login('analyste', passwords['analyste']) is not None
