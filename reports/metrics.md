# Model evaluation

Dataset: 1200 synthetic emails (seed 42), train 960 / test 240.

> Note: the dataset is synthetic and template-based, so these scores are optimistic.
> Real-world accuracy will be lower; that is why the agent escalates low-confidence emails to a human.

## Intent classifier (TF-IDF word 1-2 grams + Logistic Regression)

- 5-fold CV macro-F1: 1.000 ± 0.000
- Held-out test macro-F1: 1.000

| class | precision | recall | f1 |
|---|---|---|---|
| meeting_request | 1.00 | 1.00 | 1.00 |
| bill_renewal | 1.00 | 1.00 | 1.00 |
| newsletter | 1.00 | 1.00 | 1.00 |
| question | 1.00 | 1.00 | 1.00 |
| personal | 1.00 | 1.00 | 1.00 |
| phishing_spam | 1.00 | 1.00 | 1.00 |

Confusion matrix (rows = true, cols = predicted, order as above):

```
  40     0     0     0     0     0
   0    40     0     0     0     0
   0     0    40     0     0     0
   0     0     0    40     0     0
   0     0     0     0    40     0
   0     0     0     0     0    40
```

## Threat detector (TF-IDF char 3-5 grams + Logistic Regression, balanced)

- 5-fold CV F1: 0.998 ± 0.004
- Held-out test F1: 1.000, ROC-AUC: 1.000

Confusion matrix [[TN, FP], [FN, TP]]:

```
[[168, 0], [0, 72]]
```

## Generalisation: hand-written emails (never seen in training)

`data/eval_handwritten.csv`, 36 realistic emails written by hand, different wording from the templates.

- Intent accuracy: 0.944, macro-F1: 0.949
- Threat F1, ML model only: 0.947
- Threat F1, ML + rules (what the agent uses): 0.947 (recall 0.90, false positives 0)

The drop from the synthetic test set to this set is the honest number: the templates are easier than real mail.

Misclassified intents:

- "College bulletin": true `newsletter`, predicted `meeting_request`
- "Install help": true `question`, predicted `meeting_request`

## Algorithm comparison (intent task)

| model | 5-fold CV macro-F1 (synthetic) | macro-F1 on hand-written set |
|---|---|---|
| Multinomial Naive Bayes | 1.000 | 0.944 |
| Linear SVM | 1.000 | 0.974 |
| Logistic Regression (chosen) | 1.000 | 0.949 |

Logistic Regression is used in the agent because it gives calibrated probabilities (`predict_proba`), which the agent needs for its confidence threshold. LinearSVC has no probabilities.
