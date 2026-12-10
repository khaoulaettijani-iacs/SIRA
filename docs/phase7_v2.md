# SIRA — Console V2

## Installation

Fermer Streamlit (Ctrl+C). Extraire cette archive à la racine du projet existant après sauvegarde des fichiers sources. Les fichiers de données, les bases historiques et les tests précédents ne sont pas remplacés. Les seuls changements dans les modules `core` ajoutent un argument optionnel `checkpointer`; les anciens appels conservent le stockage mémoire.

```powershell
python -m pip show streamlit langgraph-checkpoint-sqlite
python -m scripts.setup_console
python -m pytest .\tests\ -q
python -m streamlit run app.py --server.address 127.0.0.1
```

Créer trois mots de passe distincts (12 à 128 caractères). La saisie de setup ne les affiche pas. Ne pas transmettre les mots de passe ni publier `storage/`. Les comptes sont `analyste`, `admin-securite` et `auditeur`. L'administrateur peut réinitialiser un mot de passe et révoquer les sessions du compte concerné ; cela fait de lui un acteur de confiance privilégié.

## Périmètre

- Prototype local, aucune commande système, aucun connecteur d'infrastructure. Le modèle local Qwen effectue des recommandations; les opérations existantes restent exclusivement des modifications de champs SQLite de ressources fictives.
- Une base opérationnelle `storage/sira_console.db`, distincte de `sira.db` et des anciennes bases. Initialisation automatique lors du premier accès authentifié. Les incidents importés sont persistés sous forme d'événements `INCIDENT_IMPORTED` dans le journal et reconstruits au redémarrage. Une base de checkpoints LangGraph `storage/sira_console_checkpoints.db` conserve les analyses et interruptions, une base `storage/console_auth.db` conserve les comptes, sessions et événements d'authentification.
- Trois comptes locaux préconfigurés par le script; hachage PBKDF2-HMAC-SHA256 (600 000 itérations, sel aléatoire 32 octets); jetons aléatoires stockés sous forme hachée; session d'une heure, révocation à la déconnexion et à la rotation; verrouillage de 60 secondes après cinq erreurs sur un compte connu. Pas de MFA, TLS distant, fédération IAM ni isolation face à un utilisateur disposant d'accès direct à Python ou aux fichiers locaux. Un seul processus Streamlit est prévu. Le serveur est lié à 127.0.0.1.
- L'analyste peut importer, analyser, approuver/refuser, déclencher explicitement une opération L2 approuvée, restaurer et consulter l'audit. L'auditeur consulte les indicateurs et l'audit en lecture seule. L'administrateur consulte la configuration et les états, administre les mots de passe, consulte l'audit; il n'a pas de bouton d'approbation/exécution. Les méthodes du service vérifient la session et le rôle avant les appels opérationnels. Le backend conserve ses acteurs internes `analyst-demo`, `admin-demo`, `auditor-demo`, `agent-sira`, `executor-sira`. Les événements d'authentification sont enregistrés séparément, sans secret, mais ne sont pas chaînés cryptographiquement.
- Validité d'une demande L2 : 600 secondes pour la console seulement (120 secondes ailleurs). Une autorisation expirée est refusée; elle ne peut pas être prolongée. Les expirations de blocage restent traitées par maintenance au lancement d'une analyse ou sur demande de l'analyste. Pas de tâche de fond.
- Les checkpoints ne sont pas une autorisation. Une reprise doit consulter le gestionnaire d'approbations persistant. Un crash durant une opération de graphe peut laisser une analyse incomplète : aucune reprise automatique de l'inférence ou de l'exécution. Le stockage des checkpoints doit rester local et de confiance. Les bases historiques sont intactes; aucun import automatique d'anciennes exécutions dans la console.
- Le moteur de politique interdit les doublons d'une action consommée pour le même incident et mêmes paramètres, même après restauration. Un véritable nouvel incident doit avoir un identifiant distinct. Ne pas vider le journal pour répéter une démo.
- Le journal opérationnel est tamper-evident, non immuable face à un administrateur privilégié. Les ancres exportées doivent être conservées indépendamment. Le journal d'authentification est séparé.

## Import

Télécharger le modèle depuis Investigation; choisir un identifiant d'incident unique. Un fichier contient un seul objet Incident conforme au schéma de phase 2, pas une liste. Le validateur refuse les clés dupliquées, les champs supplémentaires, les identifiants existants, les références d'actifs/comptes invalides et les adresses non permises par SimulationIP. Limite 8 Kio, contenu canonique 3000 caractères. C'est une limite de taille indicative pour le contexte LLM, pas une garantie de comptage des tokens. L'inventaire de confiance et le catalogue ne sont pas modifiables par un JSON importé. L'import ne lance pas automatiquement l'inférence.

## Validation manuelle

1. Connexion analyste et import d'un incident conforme avec un ID unique. Lancer l'analyse; vérifier la présence du nouveau dossier, des preuves, du risque et des décisions.
2. Avec un incident dont Qwen propose une action L2 admissible, ouvrir Supervision HITL, examiner les preuves, approuver ou refuser avec justification. Si approuvée, confirmer explicitement l'exécution. Ne pas considérer une recommandation L2 comme obligatoirement appropriée. Un LLM peut choisir uniquement des lectures.
3. Vérifier l'état et la version avant/après, demander rollback, vérifier état et version après restauration. Vérifier la chaîne et les événements associés dans Audit.
4. Vérifier le refus humain sur un autre incident et l'escalade L3 si proposée. Aucun bouton d'exécution ne doit être disponible pour une demande refusée/expirée ou une action L3.
5. Déconnexion puis connexion auditeur: lecture et vérification uniquement. Connexion admin: comptes, catalogue et configuration, sans autorisation opérationnelle.
6. Arrêter puis redémarrer Streamlit; se reconnecter. Les incidents et états doivent persister. Une revue en attente valide peut être retrouvée via son analyse; les demandes expirées ne sont pas exécutables.

## Tests

Les 117 tests historiques restent inchangés; 4 tests d'authentification et 5 tests de service sont ajoutés (total cible 126). Les 4 tests d'authentification ont été exécutés dans l'environnement de préparation, 4 réussis. La compilation des fichiers a été vérifiée. Les tests de service et le rendu Streamlit restent à vérifier dans l'environnement du projet, car les dépendances et le jeu de référence complet ne sont pas présents dans l'environnement de préparation.

Ne pas versionner les fichiers `storage/*.db`, `storage/*.db-wal`, `storage/*.db-shm`, les bases d'authentification ou les jetons. Conserver les preuves utiles après suppression de toute donnée sensible. Les anciennes bases ne sont pas modifiées par ce paquet.
