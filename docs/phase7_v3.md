# SIRA — Correctif de présentation V3

Appliquer par-dessus la V2, sans remplacer les bases SQLite, les comptes, les politiques ou le backend. Arrêter Streamlit avant extraction.

- Bandeau : neutralisation de la superposition du header natif Streamlit, marge haute, logo SIRA original (bouclier, S et nœuds), identité utilisateur dans un bloc avec hauteur et interligne explicites. Le logo vectoriel et sa version PNG se trouvent dans `assets/`.
- Les risques en vue d'ensemble proviennent de la dernière analyse structurée validée, à partir des événements de la chaîne d'audit (`INCIDENT_RECEIVED` et `LLM_RESPONSE` de phase analyse, associés par `run_id`). Le risque reste déterministe, indépendant du LLM. Une réception seule, un échec d'inférence ou un journal dont l'intégrité n'est pas valide ne suffit pas à afficher un risque. Une nouvelle tentative échouée ne supprime pas le dernier résultat valide. La date du résultat reste consultable dans l'historique d'investigation. La sévérité signalée par la source est distincte de l'évaluation.
- Identifiant unique pour les modèles JSON et le test d'import, sans assouplir le contrôle de doublons. L'incident nouvellement importé est présélectionné. Aucun incident existant n'est supprimé.
- Compteur des approbations consommées distinct des approbations disponibles, libellés de compromission en français et filtres d'audit explicites.
- 5 tests de présentation supplémentaires. Le test d'import précédent conserve ses assertions de refus des doublons, de persistance et d'analyse.

```powershell
python -m pytest .\tests\test_overview_v3.py .\tests\test_console_v2.py -v
python -m pytest .\tests\ -v --junitxml=results/final_pytest.xml
python -m streamlit run app.py --server.address 127.0.0.1
```

Total cible : 131 tests. Les tests de présentation sont exécutables sans LangGraph. Les tests de service et le rendu Streamlit nécessitent l'environnement complet du projet. Les sélecteurs CSS Streamlit peuvent évoluer selon la version.
