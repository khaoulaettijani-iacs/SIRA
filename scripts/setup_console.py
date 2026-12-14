from getpass import getpass
from pathlib import Path
from ui.console_auth import AuthStore,ROLES,password_ok

def main():
    path=Path(__file__).resolve().parents[1]/'storage/console_auth.db'
    if path.exists():
        raise SystemExit('Les comptes existent déjà. Utilisez Mon compte pour modifier votre propre mot de passe.')
    passwords={}
    for user in ROLES:
        while True:
            p=getpass(f'Mot de passe pour {user} (12 caractères minimum) : ')
            if password_ok(p) and p not in passwords.values() and p==getpass('Confirmer : '):
                passwords[user]=p; break
            print('Mot de passe invalide, déjà utilisé ou confirmation différente.')
    AuthStore(path).initialize(passwords)
    print('Trois comptes initialisés. Aucun mot de passe affiché.')

if __name__=='__main__': main()
