# F-01 — Attribution des opérations au compte authentifié

Patch destiné à la version Dashboard V3. Aucune migration SQL, modification des politiques, des approbations enregistrées ou des anciennes empreintes. Les opérations restent limitées aux ressources fictives SQLite.

`ConsoleService` vérifie la session via `AuthStore.require` puis transmet `p.username` comme métadonnée interne `operator`. Les identités techniques utilisées pour RBAC et PEP restent inchangées. Le nom ne provient ni du JSON importé, ni du LLM, ni d'un champ du formulaire.

- `INCIDENT_IMPORTED`, `INCIDENT_RECEIVED`, `HITL_REVIEW_REQUESTED`, `APPROVAL_GRANTED`, `APPROVAL_REJECTED`, `APPROVAL_CONSUMED`, `ACTION_EXECUTED`, `ROLLBACK_EXECUTED` : opérateur authentifié si appel depuis la console.
- `ACTION_FAILED`, `ROLLBACK_DENIED`, `APPROVAL_OPERATION_DENIED` : attribution si disponible, selon les chemins d'erreur déjà journalisés par le backend.
- `HITL_SETTLEMENT_REQUESTED`, `EXPIRY_SWEEP_REQUESTED` : demande humaine, pas une preuve de réussite de l'opération.
- Les événements techniques du graphe portent `initiated_by` lorsque connu. Une expiration automatique reste un événement `system`, avec `triggered_by` si le balayage a été explicitement demandé depuis la console.
- Les événements historiques et les appels CLI non authentifiés ne reçoivent aucune attribution rétroactive.

Les métadonnées sont incluses dans le JSON canonique déjà couvert par le chaînage SHA-256. Les transitions d'approbation, exécutions et restaurations continuent d'être journalisées dans leurs transactions respectives. Les événements de demande ne prétendent pas prouver une transition réussie.

Le dashboard présente séparément opérateur et acteur technique, ainsi qu'un filtre par opérateur. Le registre HITL récupère l'opérateur de revue depuis les événements vérifiés, sans inventer de valeur pour les anciens enregistrements.

## Validation

Depuis la racine SIRA :

```powershell
python -m pytest .\tests\test_f01_attribution.py -v
python -m pytest .\tests\ -q
```

Cible : 5 nouveaux cas et 136 cas cumulés si la base V3 comprend 131 tests. Les tests utilisent des bases temporaires et un modèle déterministe explicitement identifié. Aucun besoin de relancer setup_console.

## Limites

L'attribution est celle d'un compte local vérifié à la frontière du service, non une preuve cryptographique de l'identité physique. La session est contrôlée avant l'appel, mais les bases d'authentification et d'opérations ne partagent pas une transaction. Les interfaces Python internes sont supposées de confiance, et les scripts CLI historiques n'authentifient pas de compte. Les questions de réinitialisation de mot de passe (F-04), de stockage privilégié (F-05), de correspondance d'affichage (F-03) et de non-répudiation ne sont pas résolues par F-01.
