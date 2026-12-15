# RDX – Remote Desktop P2P (cahier des charges brut)

## Contexte
- École : l'ancien VPN + RDP natif est supprimé (expose trop le réseau : disques réseau, "pipe", risque accru avec Claude Code tournant sur les PC avec accès disques/réseau).
- Redirection de ports impossible à l'école. Pas de droits admin.
- Solution actuelle : Chrome Remote Desktop → jugée insuffisante (ergonomie, compression/qualité, latence, pas de mapping multi-écrans).

## Exigences
1. Remote desktop **peer-to-peer**, sans serveur intermédiaire, **sans VPN/tunnel** (trop dangereux).
2. Fonctionne **sans droits admin** (côté PC école au minimum).
3. Qualité : peu de compression / compression efficace sans perte de détail, fidélité couleur (16/32 bits).
4. Réactivité : faible latence, fluide.
5. **Multi-écrans à la RDP** ("Use all my monitors") : les écrans **locaux** définissent la disposition, pas les écrans distants. Fullscreen + split.
6. Tous les raccourcis clavier, touche Windows, etc.
7. Redirection audio (et périphériques système "comme le son").
8. **Sécurité maximale** : audit de sécurité, 2FA obligatoire pour lancer la connexion, anti-interception (chiffrement de bout en bout, authentification mutuelle).

## Points ouverts
Voir réponse dans la conversation (questions de cadrage).

## Compléments (round 2)
- Héberge possible : NAS Ugreen (UGOS + Docker) + nom de domaine → signalisation (et relais éventuel).
- Relais accepté **uniquement** s'il ne dégrade pas qualité/latence/réactivité.
- Souhaité : connexion même si l'écran est **verrouillé** (ne pas laisser la session ouverte).
- RustDesk portable testé : ne reste pas en tray, doit être relancé, ne marche pas écran verrouillé (pas d'admin). L'IT est au courant et d'accord avec la démarche.
- Matériel : PC école Win11 + GPU NVIDIA RTX 5060 Ti, 2 écrans (peut passer à 3). PC maison Windows, 2 écrans (peut passer à 3). Mapping dynamique 2→3 écrans.
- UDP sortant à l'école : inconnu (à tester).
- Construire OU réutiliser : les deux ouverts. Langage préféré : Rust (sinon C++).
- Public : moi d'abord, puis possiblement toute la promo.
