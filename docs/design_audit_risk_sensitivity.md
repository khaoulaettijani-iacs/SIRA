# Pré-audit de conception — sensibilité du risque d'incident

Cette expérience est additive : aucun changement du moteur de risque, des règles P16/P12, des bases ou des autorisations. Elle concerne le score d'incident, non le score d'action.

Hypothèse de conception : la sévérité reçoit un poids légèrement supérieur (0,4) afin de privilégier l'intensité du signal ; criticité et force des preuves reçoivent chacune 0,3 afin de maintenir la prise en compte du contexte et des preuves. Ce choix est une convention experte illustrative, pas une pondération apprise, validée par des experts indépendants ou optimisée sur un jeu de données. Les facteurs de sévérité et de preuve peuvent dépendre des mêmes observations. Le score n'est pas une probabilité de compromission.

Méthode : multiplicateurs 0,9/1/1,1 sur chacun des trois poids, normalisation et suppression des doublons exacts. 25 combinaisons distinctes, dont le nominal. Comparaison des scores arrondis au pair, classes et ordre des incidents. Analyse séparée des seuils 30/60/85, avec déplacements -5/0/+5 points et poids nominaux. 27 triplets de seuils. Aucun échantillonnage aléatoire.

Exécution sur l'installation : `python -m scripts.evaluate_risk_sensitivity`. Le script lit les résultats et facteurs du vrai RiskAssessment sur les cinq incidents de référence. Il vérifie que le score nominal recalculé correspond au score du modèle. Il écrit seulement results/risk_sensitivity.json. Le mode `--recorded` utilise les facteurs précédemment observés, indépendamment du code installé.

Résultat préalable sur les facteurs observés : aucune variation de classe pour les 25 combinaisons de poids, aucune inversion stricte ni nouvelle égalité des scores. Pour les 27 variantes des seuils, INC-002 et INC-005 changent de classe dans 9 cas chacun (seuil high abaissé à 55). Les autres restent stables. Il s'agit de résultats conditionnels à ces cinq cas et à ce voisinage, non d'une calibration ou d'une preuve de robustesse générale.

Les valeurs de seuil sont des bandes conventionnelles, et ne déterminent pas l'autorisation des actions. Une étude ultérieure devra examiner la sensibilité aux facteurs eux-mêmes, notamment les seuils de métriques et la dépendance entre S et E. Ne pas modifier les pondérations d'action sans revalider les bornes P16.
