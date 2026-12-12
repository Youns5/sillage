<h1 align="center">▌sillage</h1>
<p align="center"><em>le sillage de vos fichiers : lisez-le avant que quelqu'un d'autre ne le fasse.</em></p>
<p align="center"><a href="README.md">🇬🇧 English</a></p>

---

**Sillage** est un outil d'OSINT **défensif**. Il ouvre vos documents et vos photos comme le ferait un inconnu
patient, et vous montre ce qu'il pourrait en déduire - **avant** que vous ne les publiiez, envoyiez ou déposiez.

La plupart des outils de métadonnées affichent des champs. Sillage affiche des **conclusions** :

> `cmoreau` (compte trouvé dans un chemin de modèle) + `Camille Moreau` (auteur) ⇒ *les identifiants de
> l'entreprise suivent « initiale du prénom + nom »* ⇒ **tout collègue dont le nom est public a un compte devinable.**

Il **pivote aussi entre les fichiers** : même numéro de série d'appareil dans deux photos « anonymes », même
personne dans cinq documents - un seul identifiant commun suffit à les relier.

## Installation et usage

```bash
git clone https://github.com/Youns5/sillage && cd sillage
python -m pip install -e .          # aucune dépendance d'exécution

sillage demo                        # génère des fichiers fictifs et les analyse
sillage scan ./dossier-presse       # fichiers ou dossiers, récursif
sillage scan rapport.pdf -f json    # text | json | md
sillage scrub contrat.docx          # -> contrat.clean.docx, ré-analysé, fuites restantes listées
```

## Ce qu'il lit

- **DOCX / XLSX / PPTX** : propriétés, propriétés personnalisées, auteurs de révisions et de commentaires,
  liens externes (modèles), texte (chemins, partages réseau, IP privées, secrets).
- **PDF** : dictionnaire Info, XMP, fuseau horaire, **détection des sauvegardes incrémentales** (d'anciennes
  versions peuvent survivre dans le fichier).
- **JPEG** : lecteur EXIF écrit à la main : GPS, appareil, propriétaire, numéros de série, décalages, XMP.

Les secrets sont **masqués à la source** et jamais affichés.

## En garde-fou (CI / pre-commit)

```yaml
- uses: Youns5/sillage@v0.1.0
  with: { path: docs/, fail-on: high }
```

Codes de sortie : `0` ok · `1` seuil `--fail-on` atteint · `2` erreur.

## Choix de conception

- **Zéro dépendance** : un outil d'audit doit être auditable.
- **Parseurs pensés pour des entrées hostiles** : pas de parseur XML à expansion d'entités, limites contre les
  zip bombs, lecteurs EXIF/PDF bornés, test de troncature sur chaque octet d'un JPEG.
- **Nettoyage honnête** : `scrub` ré-analyse sa propre sortie et liste ce qui reste. Les PDF sont refusés
  volontairement.
- **Aucun réseau, aucune exécution, aucune télémétrie.**

Détails : [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) (en anglais).

## Éthique

Sillage n'analyse que des fichiers **qui vous appartiennent ou que vous êtes autorisé à évaluer**. Il ne fait
volontairement aucune recherche web ni résolution d'identité. Les contributions visant à cibler des personnes
seront refusées.

Licence MIT.
