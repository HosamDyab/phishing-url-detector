![phishing-url-detector, by Hosam Dyab](docs/banner.webp)

# phishing-url-detector

[![CI](https://github.com/HosamDyab/phishing-url-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/HosamDyab/phishing-url-detector/actions/workflows/ci.yml)

Scores URLs for phishing with a gradient boosting model. Only the text of the URL is analysed: nothing is visited, so checking a link never alerts the attacker. Inference runs on plain Python without any dependency.

![phishing-url-detector running in a terminal](docs/screenshot.webp)

### [Try it in your browser](https://hosamdyab.github.io/lab/)

Paste your own text and see the result. Nothing is sent anywhere: the browser version gives the same answers as this Python version.

## Install and run

```bash
pip install git+https://github.com/HosamDyab/phishing-url-detector
phishing-url-detector "http://secure-paypal.account-verify.example.top/signin/webapps/login.php?id=1"
```

```text
PHISHING 1.00  http://secure-paypal.account-verify.example.top/signin/webapps/login.php?id=1
               length_url=70, qty_dot_directory=0, file_length=9
```

Every verdict lists the features that moved the score most.

## How it works

```mermaid
flowchart LR
    U[URL] --> F[28 lexical features]
    F --> M[150 trees, model.json]
    M --> S[Score]
    M --> W[Feature contributions]
    D[(58,645 labelled rows)] --> X[Remove duplicates] --> T[train.py] --> M
```

## Results

Measured on 5,356 unseen rows. The threshold is set on a separate validation split so that at most 5% of legitimate URLs are flagged there.

| Model | ROC AUC | Recall | False positive rate | Precision |
|---|---|---|---|---|
| Logistic regression (baseline) | 0.872 | 52.1% | 3.4% | 98.5% |
| **Gradient boosting (shipped)** | **0.905** | **66.7%** | **6.2%** | **97.9%** |

Two decisions shaped these numbers:

- **Duplicates were removed before splitting.** With these features only 26,776 of the 58,645 rows are unique. Leaving the copies in would place the same URL in training and test data and make the model look better than it is.
- **The threshold follows a false alarm budget** instead of the default 0.5, because blocking legitimate sites is what makes users ignore a filter.

Precision depends on the share of phishing in the data (81% of the unique rows). In real traffic phishing is rare, so precision would be much lower.

The model is stored as JSON. A pickle file can execute code when it is loaded, which is a poor property for a security tool.

## Limits

One in three phishing URLs is missed, so this is a signal for triage and not a filter to rely on alone. Short URLs with a path can be flagged wrongly: `https://orf.at/stories/3412345/`, a news article, scores 0.82. The data is from 2020, and attackers change their habits.

## Tests

![Test run of phishing-url-detector, shortened](docs/tests.webp)

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

To retrain: `pip install -e ".[train]" && python train.py`

Data: G. Vrbančič, I. Fister Jr., V. Podgorelec, *Datasets for phishing websites detection*, Data in Brief 33 (2020), [doi:10.1016/j.dib.2020.106438](https://doi.org/10.1016/j.dib.2020.106438).

MIT, see [LICENSE](LICENSE).
