# Agent Wardpod

L'agent de [Wardpod](https://wardpod.com) s'installe dans un cluster Kubernetes. Il lit le cluster **en lecture seule** et envoie à la console Wardpod ce qu'il faut pour prioriser les vulnérabilités : les workloads, leur exposition, leurs privilèges, les vulnérabilités et l'inventaire logiciel (SBOM) de leurs images.

Ce dépôt contient tout ce qui tourne dans votre cluster : le code de l'agent, son chart Helm et la construction de son image. Vous pouvez vérifier ce qui sort du cluster, reconstruire l'image vous-même et l'installer depuis vos propres registres. La console Wardpod (serveur, calcul du score, interface) est un service distinct, au code fermé.

## Ce que l'agent envoie

Un état complet du cluster, à intervalle régulier (`collect.interval`, 10 min par défaut) et après chaque rafale de changements. Le format est le contrat [`model.Snapshot`](model/snapshot.go) :

- **Workloads** : namespace, type, nom et propriétaire ; s'il tourne ; son exposition (internet, cluster, aucune) et les objets qui y mènent, publics ou internes (type, namespace et nom des Services, Ingress, routes Gateway API et Traefik ; classe, Gateways et entryPoints), sans les noms de domaine ; les ports qu'ils ouvrent vers le pod, et si la sonde readiness de Kubernetes prouve qu'un programme y répond (l'agent ne se connecte jamais aux pods) ; si les NetworkPolicies limitent l'entrée (ouverte, limitée, fermée) ;
- **Conteneurs** : nom, image, et le résumé de leur `securityContext` (privilégié, espaces de noms de l'hôte, `hostPath`, root possible, élévation de privilèges, capacités dangereuses, système de fichiers en lecture seule, montage du jeton de compte de service et ses droits sensibles) ;
- **Vulnérabilités** des images, par digest : identifiant (CVE…), paquet, version installée et corrigée, sévérité, score et vecteur CVSS, lien, date de publication ;
- **Inventaire** (`collect.inventory`) : le SBOM CycloneDX de chaque image en service (paquets, versions, licences, purl) ;
- le nom du cluster, son environnement, la version de l'agent et le nom de son pod.

L'agent n'envoie **jamais** le contenu des images, ni celui des Secrets ou des ConfigMaps, ni les variables d'environnement des conteneurs. La seule exception : quelques variables de la configuration de l'**image** (`PHP_VERSION`, `NODE_VERSION`…, liste dans `scanner.runtimeEnv`), qui donnent la version d'un runtime compilé que trivy ne voit pas.

## Droits demandés

Un `ClusterRole` en lecture seule ([`templates/rbac.yaml`](charts/wardpod-agent/templates/rbac.yaml)) :

- `get`, `list` et `watch` sur les pods, services, replicationcontrollers, replicasets, daemonsets, statefulsets, jobs, cronjobs, ingresses, networkpolicies, routes Gateway API et IngressRoutes Traefik ;
- `get`, `list` et `watch` sur les serviceaccounts, roles, rolebindings, clusterroles et clusterrolebindings, pour savoir ce que permettrait le jeton d'un pod compromis (lire les Secrets, créer des pods, administrer le cluster). Le calcul se fait dans l'agent : seul ce verdict est envoyé, jamais les rôles. Droits facultatifs, comme `networkpolicies` : sans eux, l'agent fonctionne et la console affiche « inconnu » ;
- les rapports du Trivy Operator (`vulnerabilityreports`, `sbomreports`), avec la source `operator` seulement (obsolète) ;
- `create` sur `selfsubjectaccessreviews`, pour vérifier ses propres droits au démarrage.

Aucun droit d'écriture, aucun accès aux Secrets.

## Réseau

Une seule destination sortante : la console (`agent.serverURL`), en HTTPS, avec un certificat vérifié. Une adresse `http://` est refusée hors `localhost`, sauf avec `agent.allowInsecure`. Les redirections sont refusées, pour que le jeton ne parte jamais ailleurs.

L'agent télécharge aussi la base de vulnérabilités ([wardpod-vulnerability-db](https://github.com/ThomasSamson/wardpod-vulnerability-db) : celle de Trivy complétée par OSV.dev, GitLab Advisory Database Community et les advisories des éditeurs ; celle d'Aqua en secours ; ou vos miroirs : `scanner.dbRepository`) et tire les images de ses workloads depuis leurs registres, pour en faire le SBOM.

## Sources des vulnérabilités

`collect.source` :

- `builtin` : le scanner intégré analyse lui-même les images en service, une fois par digest. Les registres privés se déclarent par un Secret `dockerconfigjson` (`scanner.registryAuth.existingSecret`) : voir [Registres privés](#registres-privés) ;
- `auto` (par défaut) : vaut `builtin`. L'agent ne cherche plus le Trivy Operator et ne change plus de source en cours de route ;
- `operator` : **obsolète**, sera retiré dans une prochaine version. L'agent lit les rapports du Trivy Operator et le signale au démarrage.

Avec `scanner.serverMatch`, l'agent ne fait que les SBOM, et la console y cherche les vulnérabilités. Il n'y a alors aucune base de vulnérabilités dans le cluster.

### Passer du Trivy Operator au scanner intégré

Concerne la source `operator`, et `auto` dans un cluster où le Trivy Operator est installé : après la mise à jour, l'agent y passe de lui-même au scanner intégré. À prévoir avant :

- **Registres privés** : l'agent n'a pas les identifiants de l'opérateur. Créer le Secret décrit dans [Registres privés](#registres-privés) ; sans lui, ces images ne sont pas analysées.
- **Mémoire** : 2 Gio au lieu des 512 Mio qui suffisaient avec l'opérateur. C'est la limite par défaut du chart : à rétablir si vous l'aviez baissée.
- **Réseau** : le pod de l'agent doit joindre les registres de vos images et, sans `scanner.serverMatch`, celui de la base de vulnérabilités (`ghcr.io`, `mirror.gcr.io` en secours, ou vos miroirs).
- **Disque** : jusqu'à 4 Gio de cache (`scanner.cache`), sur un `emptyDir` par défaut.
- **Image** : si vous fixez vous-même l'image (`image.tag`, `image.digest`), prendre celle sans `-slim` : la variante allégée n'a pas trivy, et l'agent s'arrête au démarrage.

```sh
helm upgrade wardpod-agent oci://ghcr.io/thomassamson/charts/wardpod-agent --version <version> -n wardpod --reuse-values \
  --set collect.source=builtin \
  --set agent.resources.limits.memory=2Gi \
  --set scanner.registryAuth.existingSecret=wardpod-scan-registry   # registres privés seulement
```

Installé par la commande `kubectl apply` de la console : dans « Clusters et sources », créer un nouveau jeton pour le cluster, lancer la commande proposée dans le même namespace, redémarrer l'agent (`kubectl -n <namespace> rollout restart deployment/wardpod-agent`), puis révoquer l'ancien jeton.

La première analyse télécharge chaque image en service une fois : sa durée dépend de leur nombre et de leur taille. Une image construite ou chargée sur un nœud, sans digest de registre, ne peut pas être analysée. Une fois les images analysées, le Trivy Operator peut être désinstallé si rien d'autre ne s'en sert.

## Installation

Dans la console, « Ajouter un cluster » déclare le cluster et crée son jeton.

**Par la console** : elle donne une commande `kubectl apply` qui installe exactement le contenu de ce chart.

**Par Helm** :

```sh
kubectl create namespace wardpod
kubectl -n wardpod create secret generic wardpod-agent --from-literal=token=<jeton>
helm install wardpod-agent oci://ghcr.io/thomassamson/charts/wardpod-agent --version <version> -n wardpod \
  --set cluster.name=<nom du cluster> \
  --set agent.serverURL=<adresse de la console> \
  --set agent.existingSecret=wardpod-agent
```

Le jeton passe par un Secret créé à part : avec `--set`, il resterait dans l'historique du shell et dans les values de la release. Les values sont décrites dans [`values.yaml`](charts/wardpod-agent/values.yaml) et vérifiées par `values.schema.json` : une clé mal orthographiée est refusée.

Mise à jour : `helm upgrade wardpod-agent oci://ghcr.io/thomassamson/charts/wardpod-agent --version <version> -n wardpod --reuse-values`.

### Registres privés

L'agent a besoin d'identifiants pour analyser les images d'un registre privé. Il les lit dans un Secret `dockerconfigjson` de son namespace ; un compte en lecture seule suffit :

```sh
kubectl -n wardpod create secret docker-registry wardpod-scan-registry \
  --docker-server=registry.example.com \
  --docker-username='<utilisateur>' --docker-password='<jeton>'
```

Ajouter ensuite `--set scanner.registryAuth.existingSecret=wardpod-scan-registry` à la commande `helm install` ou `helm upgrade`.

- `imagePullSecrets` a un autre rôle : tirer l'image de l'agent lui-même.
- Les identifiants sont lus au démarrage. S'ils changent, recréer le Secret puis redémarrer l'agent : `kubectl -n wardpod delete pod -l app.kubernetes.io/name=wardpod,app.kubernetes.io/component=agent`.

## Vérifier les images et le chart

Images et chart sont signés par cosign avec la clé du projet ([`cosign.pub`](cosign.pub)) :

```sh
cosign verify --key cosign.pub docker.io/thomassamson33/wardpod-agent:<version>
cosign verify --key cosign.pub ghcr.io/thomassamson/charts/wardpod-agent:<version>
```

Chaque image porte son SBOM et sa provenance (attestations BuildKit), les licences de ses dépendances (`/usr/share/licenses/wardpod/THIRD_PARTY_LICENSES`) et celle de trivy.

## Configuration

Chaque réglage est une clé de [`config.example.yaml`](config.example.yaml), qui donne aussi sa valeur par défaut. Chaque clé est à la fois une variable d'environnement et un flag, déduits de son chemin : `collect.syncTimeout` donne `WP_COLLECT_SYNC_TIMEOUT` et `-collect.syncTimeout`. Un secret peut se lire depuis un fichier : `WP_AGENT_TOKEN_FILE`.

```sh
wardpod config -check agent                                   # configuration effective, secrets masqués
wardpod agent -dump -context <contexte kubectl> -cluster test # snapshot sur la sortie standard, rien n'est envoyé
```

Hors du cluster, l'agent exige un contexte explicite et ne prend jamais le contexte courant.

## Assistant IA (MCP)

La sous-commande `mcp` est un serveur [MCP](https://modelcontextprotocol.io) local, en stdio : elle donne à un assistant IA (Claude Desktop, Claude Code, Cursor, VS Code…) l'accès à votre console Wardpod, avec un jeton d'API personnel créé dans la console (Mon compte, plans Pro et Business). Elle tourne sur votre poste : vos données vont de la console à votre assistant, sans autre intermédiaire.

```sh
claude mcp add wardpod \
  -e WP_MCP_URL=https://<votre-console> -e WP_MCP_TOKEN=wp_pat_… \
  -- docker run -i --rm -e WP_MCP_URL -e WP_MCP_TOKEN docker.io/thomassamson33/wardpod-agent:<version> mcp
```

Pour Claude Desktop ou Cursor (`claude_desktop_config.json`, `.cursor/mcp.json`) :

```json
{
  "mcpServers": {
    "wardpod": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "-e", "WP_MCP_URL", "-e", "WP_MCP_TOKEN", "docker.io/thomassamson33/wardpod-agent:<version>", "mcp"],
      "env": { "WP_MCP_URL": "https://<votre-console>", "WP_MCP_TOKEN": "wp_pat_…" }
    }
  }
}
```

Avec le binaire (`make build`), la commande devient `wardpod mcp`. Réglages : `WP_MCP_URL`, `WP_MCP_TOKEN` (ou `WP_MCP_TOKEN_FILE`), `WP_MCP_HTTP_TIMEOUT` ; `wardpod config -check mcp` les vérifie.

- **Lecture seule par défaut** : synthèse, vulnérabilités, détail d'un finding, risque, images et plan de correction, inventaire (« où tourne ce paquet ? »), exceptions.
- **Exceptions** : avec un jeton créé avec l'option « exceptions » (compte administrateur), l'assistant peut aussi proposer une exception, retirer sa proposition et révoquer une exception. Une exception proposée reste **sans effet** tant qu'un humain ne l'a pas validée dans la console : un texte piégé dans une image ou une annotation ne peut pas, à lui seul, masquer une vulnérabilité.
- Les textes venus des clusters sont rendus à l'assistant comme des données, jamais comme des instructions. Le jeton ne quitte pas l'en-tête `Authorization` et n'apparaît dans aucun journal.

## Développement

```sh
mise install        # Go, helm, kubeconform aux versions épinglées
make lint test      # gofmt, go vet, tests (dont envtest et le chart)
make build          # bin/wardpod
make image          # images locales (Docker)
```

| Chemin | Rôle |
|---|---|
| `model` | contrat agent → console (`Snapshot`). Toute rupture incrémente `SnapshotVersion`. |
| `agent` | collecte : informers, exposition et `securityContext`, sources des vulnérabilités, envoi, boucle, sondes. |
| `scanner` | scanner intégré : pilote `trivy` (SBOM par digest en cache, recherche sur le SBOM). |
| `config` | configuration : défauts, YAML facultatif (`WP_CONFIG`), variables `WP_*`, flags. |
| `charts/wardpod-agent` | chart Helm, identique au manifeste donné par la console. |

## Contributions et sécurité

Les issues sont ouvertes, et les contributions sont acceptées à la discrétion de l'éditeur, sans engagement de support : voir [CONTRIBUTING.md](CONTRIBUTING.md). Pour signaler une faille, voir [SECURITY.md](SECURITY.md).

## Licence

[Apache 2.0](LICENSE).
