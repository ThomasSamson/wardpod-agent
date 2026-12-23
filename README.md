# Agent Wardpod

L'agent de [Wardpod](https://wardpod.com) s'installe dans un cluster Kubernetes. Il lit le cluster **en lecture seule** et envoie à la console Wardpod ce qu'il faut pour prioriser les vulnérabilités : les workloads, leur exposition, leurs privilèges, les vulnérabilités et l'inventaire logiciel (SBOM) de leurs images.

Ce dépôt contient tout ce qui tourne dans votre cluster : le code de l'agent, son chart Helm et la construction de son image. Vous pouvez vérifier ce qui sort du cluster, reconstruire l'image vous-même et l'installer depuis vos propres registres. La console Wardpod (serveur, calcul du score, interface) est un service distinct, au code fermé.

## Ce que l'agent envoie

Un état complet du cluster, à intervalle régulier (`collect.interval`, 10 min par défaut) et après chaque rafale de changements. Le format est le contrat [`model.Snapshot`](model/snapshot.go) :

- **Workloads** : namespace, type, nom et propriétaire ; s'il tourne ; son exposition (internet, cluster, aucune) et les objets qui l'exposent (Service, Ingress, routes Gateway API et Traefik) ;
- **Conteneurs** : nom, image, et le résumé de leur `securityContext` (privilégié, espaces de noms de l'hôte, `hostPath`, root possible, élévation de privilèges, capacités dangereuses, système de fichiers en lecture seule, montage du jeton de compte de service) ;
- **Vulnérabilités** des images, par digest : identifiant (CVE…), paquet, version installée et corrigée, sévérité, score, lien, date de publication ;
- **Inventaire** (`collect.inventory`) : le SBOM CycloneDX de chaque image en service (paquets, versions, licences, purl) ;
- le nom du cluster, son environnement, la version de l'agent et le nom de son pod.

L'agent n'envoie **jamais** le contenu des images, ni celui des Secrets ou des ConfigMaps, ni les variables d'environnement des conteneurs. La seule exception : quelques variables de la configuration de l'**image** (`PHP_VERSION`, `NODE_VERSION`…, liste dans `scanner.runtimeEnv`), qui donnent la version d'un runtime compilé que trivy ne voit pas.

## Droits demandés

Un `ClusterRole` en lecture seule ([`templates/rbac.yaml`](charts/wardpod-agent/templates/rbac.yaml)) :

- `get`, `list` et `watch` sur les pods, services, replicationcontrollers, replicasets, daemonsets, statefulsets, jobs, cronjobs, ingresses, routes Gateway API et IngressRoutes Traefik ;
- les rapports du Trivy Operator (`vulnerabilityreports`, `sbomreports`) s'il est utilisé ;
- `create` sur `selfsubjectaccessreviews`, pour vérifier ses propres droits au démarrage.

Aucun droit d'écriture, aucun accès aux Secrets.

## Réseau

Une seule destination sortante : la console (`agent.serverURL`), en HTTPS, avec un certificat vérifié. Une adresse `http://` est refusée hors `localhost`, sauf avec `agent.allowInsecure`. Les redirections sont refusées, pour que le jeton ne parte jamais ailleurs.

Avec le scanner intégré, l'agent télécharge aussi la base de vulnérabilités ([wardpod-vulnerability-db](https://github.com/ThomasSamson/wardpod-vulnerability-db) : celle de Trivy complétée par OSV.dev, GitLab Advisory Database Community et les advisories des éditeurs ; celle d'Aqua en secours ; ou vos miroirs : `scanner.dbRepository`) et tire les images de ses workloads depuis leurs registres, pour en faire le SBOM.

## Sources des vulnérabilités

`collect.source` :

- `auto` (par défaut) : le Trivy Operator s'il est installé et lisible, sinon le scanner intégré ;
- `operator` : uniquement les rapports du Trivy Operator. L'image allégée (`-slim`), sans trivy, suffit ;
- `builtin` : le scanner intégré analyse lui-même les images en service, une fois par digest. Les registres privés se déclarent par un Secret `dockerconfigjson` (`scanner.registryAuth.existingSecret`) : voir [Registres privés](#registres-privés).

Avec `scanner.serverMatch`, l'agent ne fait que les SBOM, et la console y cherche les vulnérabilités. Il n'y a alors aucune base de vulnérabilités dans le cluster.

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

Avec le scanner intégré, l'agent a besoin d'identifiants pour analyser les images d'un registre privé. Il les lit dans un Secret `dockerconfigjson` de son namespace ; un compte en lecture seule suffit :

```sh
kubectl -n wardpod create secret docker-registry wardpod-scan-registry \
  --docker-server=registry.example.com \
  --docker-username='<utilisateur>' --docker-password='<jeton>'
```

Ajouter ensuite `--set scanner.registryAuth.existingSecret=wardpod-scan-registry` à la commande `helm install` ou `helm upgrade`.

- Avec le Trivy Operator, ce Secret ne sert pas : l'opérateur utilise ses propres identifiants.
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
