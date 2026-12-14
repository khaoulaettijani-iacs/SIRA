# F-02 — Atteignabilité des règles L2

P11 (score d'action >= 70) est retirée des décisions nouvelles. Son ID reste historique.

Le modèle est déterministe et heuristique : R = round(0,4 I + 0,3 C + 0,3 D), D = difficulté de restauration.
Après P09/P10, les maxima nominaux sont : blocage temporaire 21 (I=30,C=20,D=10), isolation 54 (60,75,25), désactivation standard 48 (60,50,30).
Pour l'isolation low/medium/high : 38/46/54, avec l'arrondi Python. Les cibles critiques/protégées sont déjà L3 ; P08, P09 et P10 ne changent pas.

P16 est un garde-fou de cohérence fermé : seules les trois capacités L2 supportées sont admissibles, et un score hors de l'enveloppe de conception produit DENY. Ce n'est ni un seuil de risque calibré ni un nouveau mécanisme d'escalade. L'enveloppe doit être revue si le catalogue ou le modèle change. La règle P12 reste obligatoire pour les L2 nominales. Les scores restent informatifs et ne donnent jamais de permission.

Aucun changement de configuration, de modèle de score, de base, de journal historique, d'identité ou d'exécuteur. Les anciennes traces ne sont pas recalculées. En cas de changement des fichiers de politique, revoir les demandes existantes selon le processus de revalidation. F-12 (calibration/proportionnalité) reste distinct.

Validation : `python -m pytest tests/test_f02_policy.py -v` (7 cas), puis campagne complète (143 cas attendus si les 136 précédents sont conservés). Les tests utilisent des ressources fictives en mémoire. La modification de l'enveloppe en test est une injection de faute interne, pas un scénario d'exploitation.
