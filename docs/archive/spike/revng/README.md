# spike/revng — diff de modèle pour le bloc B0

`model-base.yml` : modèle rev.ng de `revchall` exporté par le daemon
(`GET /api/uv/engine/api/model`, epoch 8).

`step-up-diff.py` : applique un diff entre deux modèles et rend le C d'une
fonction, en passant par le **relais** du service (`/api/uv/engine/api/…`) —
le daemon n'écoute que dans le conteneur.

```sh
python3 spike/revng/step-up-diff.py ancien.yml nouveau.yml \
  --show-c "/function/0x10017c0:Code_x86_64"
```

Le diff est calculé par `revng model diff` **dans le conteneur** (les YAML y sont
copiés par `docker cp`), puis envoyé en `configuration["apply-diff"]`.
`revng model diff` sort en code 1 quand les fichiers diffèrent : c'est normal.
