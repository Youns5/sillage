<h1 align="center">▌sillage</h1>
<p align="center"><em>Le sillage que vos fichiers laissent derrière eux : lisez-le avant que quelqu'un d'autre ne le fasse.</em></p>
<p align="center">
  <a href="https://github.com/Youns5/sillage/actions/workflows/ci.yml"><img alt="ci" src="https://github.com/Youns5/sillage/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="python" src="https://img.shields.io/badge/python-3.9%2B-informational">
  <img alt="dependencies" src="https://img.shields.io/badge/runtime%20dependencies-0-success">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-blue">
</p>

---

**Sillage** est un outil OSINT **défensif**. Il examine vos documents et vos photos comme le ferait un inconnu
patient, puis indique ce qu'on pourrait en déduire — **avant** que vous ne les publiiez, les joigniez ou les
téléversiez.

La plupart des outils de métadonnées affichent des champs. Sillage affiche des **conclusions** :

> `cmoreau` (identifiant trouvé dans le chemin d'un modèle) + `Camille Moreau` (auteur) ⇒ *les identifiants
> de l'entreprise suivent « initiale du prénom + nom »* ⇒ **tout collègue dont le nom est public est désormais
> associé à un identifiant devinable.**

Il **croise aussi les fichiers** : le même numéro de série d'appareil dans deux photos « anonymes », la même
personne dans cinq documents — un seul identifiant commun suffit à les relier.

```
{excerpt}
  ...
```
<sub>Sortie réelle de `sillage demo`. Toutes les personnes, tous les hôtes et tous les jetons des exemples sont fictifs.</sub>

## Installation et utilisation

```bash
git clone https://github.com/Youns5/sillage && cd sillage
python -m pip install -e .          # aucune dépendance d'exécution

sillage demo                        # génère des fichiers fictifs et les analyse
sillage scan ./dossier-presse       # fichiers ou dossiers, récursif
sillage scan rapport.pdf -f json    # text | json | md
sillage scrub contrat.docx          # -> contrat.clean.docx, réanalyse, fuites restantes listées
```

## Version Web

Le dossier `web/` contient un site statique (page d'accueil + analyseur) qui fonctionne **entièrement dans
le navigateur** : aucun téléversement, aucune étape de compilation. Ouvrez `web/index.html` directement, ou
exécutez `make web` puis consultez <http://localhost:8000>. Il est déployé sur GitHub Pages via
`.github/workflows/pages.yml` (Paramètres → Pages → Source : *GitHub Actions*).

## Organisation du dépôt

```
src/sillage/      paquet Python (extracteurs, inférence, nettoyage, interface CLI)
tests/            suite unittest (sans dépendances)
web/              page d'accueil, analyseur, css/, js/, icônes
docs/             THREAT_MODEL.md, ARCHITECTURE.md
.github/          CI, déploiement Pages, Dependabot, modèles d'issues et de PR
action.yml        GitHub Action          .pre-commit-hooks.yaml   hook pre-commit
```

## Ce qu'il lit

| Format | Couches examinées |
|---|---|
| **DOCX / XLSX / PPTX** (ainsi que les variantes à macros ou modèles) | propriétés principales et applicatives, propriétés personnalisées, auteurs des modifications suivies et des commentaires, relations externes (modèles, liens), texte du corps à la recherche de chemins, de partages, d'IP ou de secrets |
| **PDF** | dictionnaire Info, paquet XMP, fuseau horaire déduit des dates, **détection des mises à jour incrémentales** (des versions antérieures peuvent subsister dans le fichier) |
| **JPEG** | lecteur EXIF/TIFF écrit à la main : GPS, appareil, propriétaire, numéros de série, décalages, UserComment, XPAuthor ; XMP |

Détecteurs de texte libre : chemins personnels Windows/macOS/Linux (→ noms de compte), partages UNC, adresses
RFC 1918, suffixes d'hôtes internes, adresses e-mail, identifiants dans les URL, paramètres de requête secrets,
jetons AWS/GitHub et en-têtes PEM. **Les secrets sont masqués à la source et ne sont jamais affichés.**

## Utiliser Sillage comme garde-fou

```yaml
# .github/workflows/leaks.yml
- uses: actions/checkout@v4
- uses: Youns5/sillage@v0.1.0
  with: { path: docs/, fail-on: high }
```

```yaml
# .pre-commit-config.yaml
- repo: https://github.com/Youns5/sillage
  rev: v0.1.0
  hooks: [{ id: sillage }]
```

Codes de sortie : `0` aucune alerte · `1` une découverte atteint `--fail-on` · `2` erreur ou entrée illisible.

## Notation

Chaque fichier reçoit un score d'exposition de 0 à 100 (`clean` → `faint trace` → `readable` → `loud` → `open book`,
respectivement « propre », « trace faible », « lisible », « voyant » et « livre ouvert »). Les pondérations sont
de 30 / 12 / 4 pour les découvertes haute / moyenne / faible, avec des **rendements décroissants par catégorie** :
dix auteurs ne valent pas dix fois plus qu'un seul. Ce score aide au tri, il ne constitue pas un verdict.

## Pourquoi il est conçu ainsi

- **Zéro dépendance.** Un outil chargé d'auditer la confiance doit pouvoir être audité en une après-midi.
- **Analyseurs conçus pour des entrées hostiles.** Extraction par expressions régulières plutôt que parseur XML
  avec expansion d'entités, limites sur les membres et la taille des archives pour contrer les bombes ZIP,
  lecteurs EXIF et chaînes PDF bornés, et test donnant au parseur chaque troncature possible d'un JPEG
  (il doit signaler une erreur sans jamais générer d'exception).
- **Nettoyage honnête.** `scrub` efface les champs d'identité, réinitialise les horodatages des entrées ZIP,
  retire les données EXIF/XMP, puis **réanalyse sa propre sortie** et liste ce qui subsiste. Les PDF sont
  volontairement refusés.
- **Aucun réseau, aucune exécution de code, aucune télémétrie.**

Détails et limites : [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Éthique

Sillage examine les fichiers **dont vous êtes propriétaire ou que vous êtes autorisé à évaluer**. Il ne recherche
volontairement rien sur le Web, ne résout aucune identité et n'interroge aucun service tiers. Toute contribution
destinée à transformer l'outil en moyen de ciblage d'individus sera refusée (voir [CONTRIBUTING](CONTRIBUTING.md)).

## Feuille de route

- [ ] Sortie SARIF pour l'analyse de code GitHub
- [ ] PNG (`tEXt`, `eXIf`), ODF, blocs MP4
- [ ] Fichier `--baseline` pour accepter les découvertes déjà connues en CI
- [ ] Différentiel entre exécutions : « quelles nouvelles fuites cette version révèle-t-elle par rapport à la précédente ? »

## Développement

```bash
python -m unittest discover -s tests -v
```

Sous licence MIT.
