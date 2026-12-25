# WebSentinel — AI-Based Web Application Blocker

**Information Security semester project** | Python, HTML, CSS, JavaScript, SQLite

WebSentinel uses supervised machine learning to assess incoming requests and deny suspicious access to a protected demo web application. It also includes a URL/text analysis mode that evaluates phishing-like link patterns without making external requests. The URL analysis mode is not a browser-wide blocker.

## Run the project

Requirements: Python 3.9+ and a modern web browser. No pip installs, API keys, cloud service, or Ollama needed.

1. Extract the ZIP.
2. Open Terminal (macOS/Linux) or PowerShell (Windows) in the extracted `ai-web-blocker` folder.
3. Run:
   - macOS/Linux: `python3 server.py`
   - Windows: `py server.py`
4. Open **http://127.0.0.1:8765** in a browser.
5. Stop the server with Ctrl+C.

If port 8765 is busy, use `python3 server.py --port 8766` and open http://127.0.0.1:8766 instead.

## Demonstration (2–4 minutes)

1. Show the empty overview. Explain that the dashboard is connected to the local Python backend.
2. Open **Live gateway test** and choose **Benign**, then click Send protected request. HTTP **200** and ALLOWED should appear. The demo catalogue was reached.
3. Choose **SQL injection**. HTTP **403** and BLOCKED should appear. Explain the gateway checks the request before returning demo application data.
4. Repeat with XSS and Traversal. Review the risk and contributing features.
5. Switch to **URL / text analysis**, select **Phishing-like URL**, and analyze it. The result is a policy decision, not an actual external browser navigation or URL reputation check.
6. Under Policy & model, switch to **Monitor** mode, save, and repeat the SQL-injection test. The request receives HTTP 200 with MONITORED: it is logged without being denied.
7. Switch back to Enforce. Show the event history, CSV export and evaluation metrics.
8. **Attack demo (the highlight).** Open **Attack demo**, choose **SQL injection: dump user accounts** and click **Run side by side**. Without the gateway, the vulnerable search leaks every username and password (HTTP 200). Through WebSentinel the same input gets HTTP 403 and the query never runs. Then try **Normal search** to show legitimate users are unaffected.

The examples are inert strings for an educational demo; no attacks are sent to real services.

## AI architecture

Incoming HTTP request → decode (URL-decoding up to 4 layers, HTML entities, SQL `/**/` comments) → 27 engineered security indicators + 4,096 hashed character 3-gram features → logistic regression → risk score → configurable threshold → allow, block or monitor → log in SQLite.

The model is trained at start-up (about 0.3 s) with stochastic gradient descent on 1,600 requests from a seeded, varied generated corpus (`dataset.py`). 400 generated requests are held out as a test split. A separate blind set of 40 hand-written requests is used as a final check. The dashboard shows accuracy, precision, recall and the confusion matrix for both sets at the current threshold.

Each decision is explained by the indicators that fired (with learned weights) and the character patterns that contributed most. The indicator patterns are hand-written; all weights, including those of the 4,096 character-pattern features, are learned. Risk scores are model estimates, not calibrated probabilities. This is classical machine learning, not a large language model.

### Evaluation

`python3 evaluate.py` reproduces the comparison in the report: a rule-only baseline, logistic regression on indicators only, and the deployed model (indicators + n-grams). It runs 5-fold cross-validation, the held-out split, the review set and the blind challenge set. Add `--errors` to list misclassified samples.

## Project structure

- `server.py`: HTTP server, actual access gate, APIs, SQLite policy and traffic history.
- `classifier.py`: normalisation, indicators, n-gram hashing, logistic regression, explanations, metrics, rule-only baseline.
- `dataset.py`: generated training corpus, review set and blind challenge set.
- `evaluate.py`: reproducible model comparison used in the report.
- `docs/screenshots/`: dashboard screenshot used in the report.
- `static/`: dashboard and controls.
- `vulnerable_app.py`: deliberately vulnerable product search for the attack demo (in-memory, invented data).
- `tests/test_project.py`: 17 model, gateway and demo tests.
- `PROJECT_REPORT.md`: project report, results, references and viva guide.

### API

| Method | Endpoint | Function |
|---|---|---|
| GET | / | Dashboard |
| GET / POST | /protected and subpaths | Protected demo application (HTTP 200 or 403) |
| GET | /protected/search?q= | Vulnerable search, reached only if WebSentinel allows the request |
| GET | /direct/search?q= | Same vulnerable search with no gateway (attack demo only) |
| POST | /api/scan | Evaluate a URL/text without contacting it; JSON target |
| GET | /api/dashboard | Event history, metrics, policy |
| POST | /api/policy | Set threshold (0.10–0.95) and mode (enforce/monitor) |
| POST | /api/clear | Remove local event logs |
| GET | /api/health | Local health check |

## Testing

Run `python3 -m unittest discover -s tests -v` within the project folder (or `py -m unittest discover -s tests -v` on Windows).
The test suite runs against a temporary database. It uses a real local HTTP server if the environment permits binding a port; otherwise it exercises the same production request-handling methods in memory.

## Important limitations

This is a local demonstration, not production security software. It is not a reverse proxy to external web servers, browser extension, DNS blocker, or complete WAF implementation. It cannot stop all malicious requests and is not a replacement for secure coding, parameterized queries, output encoding, authentication, or a professional WAF. The small hand-labelled dataset is not representative of real-world threat distributions. Novel attacks, obfuscation, unusual legitimate traffic and model evasion can cause incorrect decisions.

The server only answers to `Host: 127.0.0.1` or `localhost` (DNS-rebinding protection). Only run on the loopback interface. The dashboard has no authentication and stores submitted request text in a local SQLite file, so don't submit actual passwords, private data or session tokens. Do not expose the prototype to the network. Use the built-in examples for the presentation.

## Before submitting

Running the server creates `events.sqlite3` in this folder. Delete it before zipping the project so your test traffic is not submitted.
