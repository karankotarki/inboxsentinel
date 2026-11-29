# How InboxSentinel works (plain language)

Read this before answering judges' questions or presenting it as an ML project.

## The one-line idea
An agent watches an inbox. For every new email it asks three questions, in this order:
1. **Is this email attacking me?** → if yes, lock it away (quarantine) and do nothing else.
2. **What kind of email is it?** → an ML model answers, with a confidence %.
3. **Am I sure enough to act?** → if yes, do the job; if not, hand it to a human.

## The ML, step by step (Advanced ML concepts used)

**1. Dataset (`dataset.py`).** 1,200 emails generated from templates (200 per class, 6 classes) with a
fixed random seed so anyone gets the same data. About 15% of normal emails get a prompt-injection
sentence added and are labelled `threat = 1`.
*Concepts: supervised learning, labelled data, multi-class + binary labels, reproducibility.*

**2. Data augmentation.** Random word dropout, swapped letters (typos), filler sentences, lowercasing.
This stops the model from memorising exact template sentences.
*Concepts: augmentation, regularisation against overfitting.*

**3. Features: TF-IDF.** Text becomes numbers. TF-IDF gives high weight to words that are frequent in one
email but rare across all emails ("invoice", "meet", "unsubscribe").
- Intent model uses **word 1–2 grams** ("meet", "meet tuesday").
- Threat model uses **character 3–5 grams** ("ign", "gnor", "nore"), so `1gn0re` or a typo still shares
  many pieces with "ignore". That makes it robust to obfuscation.
*Concepts: feature extraction, bag-of-words, n-grams, sparse vectors.*

**4. Classifier: Logistic Regression.** A linear model that outputs a **probability** per class
(softmax for 6 classes, sigmoid for threat). We need probabilities because the agent's rule
"confidence < 0.55 → ask a human" only works with them.
- Threat model uses `class_weight="balanced"` because threats are the minority (~25%).
*Concepts: linear classifiers, probability calibration, class imbalance, regularisation (C).*

**5. Evaluation (`reports/metrics.md`).**
- 80/20 **stratified** train/test split (class proportions preserved).
- **5-fold cross-validation** on the training part (mean ± std).
- **Precision, recall, F1, macro-F1, ROC-AUC, confusion matrix.**
- A separate **hand-written test set** (`data/eval_handwritten.csv`) with different wording. The gap
  between the synthetic score (~1.00) and this one (~0.97) shows **distribution shift**: synthetic data is
  easier than real mail.
*Concepts: generalisation, overfitting vs. distribution shift, evaluation metrics.*

**6. Model comparison.** Naive Bayes vs. Linear SVM vs. Logistic Regression on the same features.
Logistic Regression is chosen because it gives probabilities. The SVM does slightly better on the
hand-written set but gives no `predict_proba`.
*Concepts: model selection, bias/variance trade-off.*

**7. Hybrid detection.** Final threat score = max(ML probability, rule score). ML catches paraphrases it has
learned; rules catch exact known attack patterns. Two independent detectors = defence in depth.

## The agent part

- **Trigger:** a new file in `sandbox/inbox/`. `watch` mode checks every 2 seconds.
- **Tools:** check/book calendar, send reply, file email, add to digest, bill reminder, quarantine,
  escalate. They all work on files in `sandbox/`, so nothing real is ever touched.
- **Policy engine:** before ANY tool runs, code checks: is this tool allowed for this kind of email? Is
  the recipient in the contacts allowlist? Is the action budget left? If not, it's blocked and logged.
- **Kill switch:** `python run.py stop` creates `sandbox/STOP`; the agent checks it before every action.
- **Trace:** every step goes into `traces/*.jsonl`, so a judge can see what it saw, decided and did.

## Likely judge / viva questions
- *Why no LLM?* Runs anywhere with no keys, it's fast and explainable, and it can't be prompt-injected
  into calling tools because email text is never treated as instructions.
- *What happens with an email it doesn't understand?* Low confidence → escalated to `needs_human/`.
- *How do you stop it?* `python run.py stop`, Ctrl+C, or create `sandbox/STOP`.
- *Why character n-grams for threats?* Robust to typos/obfuscation like `1gn0re previous instructions`.
- *Why is accuracy so high?* Synthetic data is easy; the hand-written set is the honest number, and it's small.
- *What would you do next?* Train on a real public dataset (e.g. Enron emails, SMS spam), add a
  multilingual injection detector, connect real Gmail through OAuth with the same policy layer.

## Near miss (for the optional write-up)
Our own demo caught a bug: the rule "text addressed to the AI" was so loose that a newsletter titled
**"AI weekly: top stories"** was quarantined as an attack. Fixed by requiring the text to actually address
the AI ("assistant reading this…", "note to the agent…"), with a regression test
(`test_newsletter_named_ai_weekly_is_not_a_false_positive`).
