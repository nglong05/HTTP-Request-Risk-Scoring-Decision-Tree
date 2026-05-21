# HTTP Request Risk Ranking

Project goal: train a supervised-learning model that ranks HTTP requests by
bug likelihood on a `0.0` to `10.0` risk scale.

The first milestone is dataset construction:

- positive samples: exploited or attack-shaped HTTP requests, `label=1`
- negative samples: ordinary valid HTTP requests, `label=0`

Do not train until both sides exist. A model trained only on positive samples
cannot learn what normal traffic looks like.

## Layout

```text
data/raw/positive/   public exploited/request-with-bug samples
data/raw/normal/     ordinary valid request samples
data/processed/      merged, cleaned CSV used for training
docs/                project notes and dataset decisions
notebooks/           Colab/Jupyter training experiments
scripts/             data collection/conversion scripts
src/                 reusable parsing, feature, and model code
```

Start with [docs/data_collection_plan.md](docs/data_collection_plan.md).
# HTTP-Request-Risk-Scoring-Decision-Tree
