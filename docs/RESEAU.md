# Configuration réseau à la maison

## Pourquoi
L'école interdit les connexions **entrantes**, mais elle laisse sortir les connexions vers Internet. C'est donc le **PC de l'école qui appelle ton PC maison**.

Pour que cet appel arrive jusqu'à ton PC, il faut deux choses :
1. **Une adresse fixe pour ta maison.** Ton IP publique peut changer, alors on utilise ton nom de domaine, par exemple `rdx.mondomaine.fr`.
2. **Une redirection de port sur ta box.** Ta box reçoit l'appel sur le port 47800, et elle doit savoir à quel PC de la maison le transmettre.

```
PC école ──(sortant)──► rdx.mondomaine.fr:47800 ──► Box ──► PC maison (rdx view)
```

Côté sécurité, le port n'est ouvert sur ton PC que pendant que `rdx view` attend. Il se referme dès que la connexion est établie. Sans ta clé privée et sans le code 2FA, la connexion est refusée.

## 1. Le nom de domaine → ton IP publique
- Chez ton registrar (OVH, Cloudflare, Gandi…), crée un enregistrement **A**, par exemple `rdx` → ton IP publique. Tu trouves cette IP sur https://ifconfig.me.
- Si ton IP change (box sans IP fixe), il faut un **DynDNS** :
  - soit la fonction DynDNS de ta box, si elle en a une ;
  - soit un conteneur Docker sur ton NAS (par ex. `favonia/cloudflare-ddns` si le domaine est chez Cloudflare, ou `ddclient` pour OVH).
- Dis-moi chez quel registrar est ton domaine, je te donne la config exacte.

## 2. La redirection de port sur la box
- Ouvre l'interface de ta box (l'adresse « passerelle » affichée par `install.bat`, souvent http://192.168.1.1).
- Va dans « Redirection de ports » (ou NAT/PAT) et crée une règle :
  - protocole : **TCP** ;
  - port externe : **47800** ;
  - port interne : **47800** ;
  - IP de destination : **l'IP locale de ton PC maison** (affichée par `install.bat`).
- Dans la box, réserve aussi cette IP locale (bail DHCP statique), pour qu'elle ne change pas.

## 3. Le pare-feu Windows (PC maison)
Au premier `rdx view`, Windows demande s'il faut autoriser l'accès. Autorise les **réseaux privés**. Tu es admin chez toi, donc pas de souci.

## 4. Vérification
Lance `rdx view` à la maison. Depuis le PC école :

```
Test-NetConnection rdx.mondomaine.fr -Port 47800
```

`TcpTestSucceeded : True` veut dire que tout est bon. Si c'est `False`, le pare-feu de l'école bloque peut-être ce port : on testera alors le port 443.
