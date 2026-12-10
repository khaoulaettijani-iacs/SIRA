# SIRA — Phase 7 / Console SOC

## Installation

Depuis la racine du repository SIRA, extraire l'archive Phase 7. Elle ajoute `ui/`, `tests/test_phase7.py`, `.streamlit/config.toml` et remplace `app.py`. Elle ne remplace pas les modules du backend.

```powershell
python -m pip show streamlit pandas
python -m pytest tests/test_phase7.py -v
python -m pytest tests/ -q
python -m streamlit run app.py --server.address 127.0.0.1
```

Si pandas ou streamlit est absent, `python -m pip install streamlit pandas` ; puis actualiser `requirements.txt` et le verrou des versions lors de la finalisation du repository.

Ouvrir http://127.0.0.1:8501. Le serveur est local et le mode de démonstration est sans authentification. Ne pas exposer sur le réseau.

## Parcours de démonstration

1. Créer un espace en mode **Scénario déterministe**, ouvrir Investigation, sélectionner INC-001 et lancer l'analyse.
2. Ouvrir Supervision HITL, vérifier les preuves, choisir Approuver et saisir une justification. Enregistrer la revue. Vérifier qu'aucune exécution n'est encore comptée.
3. Confirmer explicitement la modification fictive et cliquer Exécuter. Observer les états et l'audit.
4. Ouvrir Ressources & rollback, développer l'exécution, confirmer la restauration avec justification. Vérifier le retour à l'état initial et la version 2.
5. Ouvrir Audit & traçabilité : vérifier l'intégrité et inspecter APPROVAL_GRANTED, APPROVAL_CONSUMED, ACTION_EXECUTED, ROLLBACK_EXECUTED.
6. Dans un autre espace, tester INC-004 (HUMAN_ONLY) ; aucune autorisation L2 ne doit être créée. Tester également le refus humain de INC-001 ou INC-003 dans un espace neuf.
7. Créer un espace **LLM local**, vérifier Ollama, analyser INC-003. Les propositions varient ; n'approuver que pour une démonstration justifiée et uniquement dans le simulateur.
8. Ouvrir Assurance & preuves pour consulter les résultats de phase 6, les bases historiques et le catalogue.

## Contrats de sécurité

- Le dashboard appelle le backend Phase 5 ; il ne calcule pas lui-même les permissions et n'écrit pas de SQL de mutation.
- Les nouveaux espaces utilisent `storage/dashboard_<uuid>.db`, indépendants des bases historiques. Le registre historique est lu via SQLite `mode=ro`.
- Le mode déterministe est explicitement distinct du véritable LLM. Les compteurs actifs ne sont pas agrégés avec les preuves de phase 6.
- Les rôles humains sont simulés : la console n'est pas un système IAM. Utiliser un seul opérateur local.
- Les approbations restent persistantes ; les checkpoints LangGraph et le runtime sont en mémoire de session. Une actualisation complète / déconnexion peut perdre la session. Les bases précédentes restent sur disque, mais la console ne reprend pas leur workflow automatiquement. Une demande en cours doit être résolue avant un nouvel espace ; en cas de perte de session, attendre expiration et ouvrir un espace neuf.
- L'approbation et l'exécution restent distinctes. La console ne permet d'exécuter que les demandes approuvées du dernier workflow terminé ; le PEP revalide l'état persistant. Le compte à rebours affiché est une date UTC, et les contrôles backend prévalent.
- Aucune tâche de maintenance automatique en arrière-plan : l'expiration est traitée au lancement d'une analyse ou via le bouton de maintenance.
- La chaîne d'audit n'est pas une preuve de non-répudiation ; conserver les ancres indépendamment.
- Les données et les sorties LLM sont affichées avec des composants natifs ; le CSS statique ne reçoit pas de texte du modèle.

## Vérification

`test_phase7.py` ajoute quatre cas de test concernant les requêtes de présentation et leur cohérence avec le backend. Le rendu Streamlit, le cycle HITL visuel et les erreurs doivent également être vérifiés manuellement sur la machine Windows. Les tests des phases précédentes restent inchangés.
