# Cryptographic Playground User Guide

This guide explains exactly how to use the app after you have started the backend and frontend locally.

## 1. Start The App

Open two PowerShell terminals from the project root:

```powershell
C:\Users\sarth\OneDrive\Documents\VS_coding\CP lab\proj2
```

### Backend

```powershell
cd backend
& "..\.venv\Scripts\python.exe" -m uvicorn app.main:app --reload --port 8000
```

Backend should show:

```text
Uvicorn running on http://127.0.0.1:8000
```

You can test it in the browser:

```text
http://localhost:8000/health
```

Expected result:

```json
{"status":"ok"}
```

### Frontend

```powershell
cd frontend
npm run dev
```

Open the frontend URL shown by Vite, usually:

```text
http://127.0.0.1:5173
```

No external API key is required. All cryptography, attacks, history, and exports run locally.

## 2. Sign In

At the top of the app, use the Authentication panel.

1. Enter any email, for example:

```text
researcher@lab.local
```

2. Enter any password, for example:

```text
Study!234
```

3. Click `Register`.
4. If the account already exists, click `Login`.

How to judge it works:

- The status should say `Account created` or `Signed in`.
- Token should show `stored locally`.
- History features will now save your runs.
- Refreshing the browser should keep you signed in. The local session token lasts 30 days by default.

## 3. Dashboard

Use the `Dashboard` tab to inspect the overall lab state.

What you can see:

- API health
- Number of stored runs
- Average score from recent experiments
- Recent score chart
- Key strength heatmap

How to judge it works:

- API should show `OK`.
- After running encryption, attack, or batch workflows, the run count should increase.
- The heatmap and charts should change based on real stored results.

## 4. Encryption Lab

Use this screen to generate real ciphertext and keys.

### RSA-Like Public Key

1. Open `Encryption Lab`.
2. Select `RSA-like`.
3. Enter plaintext, for example:

```text
hello crypto lab
```

4. Set RSA key bits, for example:

```text
32
```

5. Click `Encrypt`.

Expected output:

- `ciphertext`
- `public_key` with `n` and `e`
- `private_key` with `p`, `q`, `phi`, and `d`
- `strength_score`
- `math_trace`

Now click `Decrypt latest ciphertext`.

How to judge it works:

- Decryption should return your original plaintext.
- `math_trace` should show real RSA number theory values like `n`, `phi`, `e`, and `d`.

### XOR Symmetric Cipher

1. Select `XOR symmetric`.
2. Enter plaintext.
3. Enter an XOR key, for example:

```text
neon-key
```

4. Click `Encrypt`.
5. Click `Decrypt latest ciphertext`.

How to judge it works:

- Ciphertext should be base64-like text.
- Decryption should return the original plaintext.
- Short keys should show weaker strength.

### Custom Modular Cipher

1. Select `Custom modular cipher`.
2. Use:

```text
modulus = 257
a = 5
b = 19
```

3. Click `Encrypt`.
4. Click `Decrypt latest ciphertext`.

How to judge it works:

- Decryption should return the original plaintext.
- If `a` is not coprime with the modulus, the backend should reject it because modular inverse does not exist.

## 5. Attack Lab

Use this screen to attack ciphertext produced by the app.

### Seed From Latest Encryption

After encrypting something in `Encryption Lab`:

1. Open `Attack Lab`.
2. Click `Seed from latest encryption`.
3. Confirm the algorithm and ciphertext are filled.

### RSA Factorization Attack

1. Encrypt using RSA first.
2. Open `Attack Lab`.
3. Select `RSA-like factorization attack`.
4. Make sure `n` and `e` are filled.
5. Click `Launch attack`.

Expected output:

- `success_probability`
- `time_to_compromise`
- `attack_efficiency_score`
- `weakness_classification`
- recovered factors
- recovered plaintext when factorization succeeds

How to judge it works:

- With small local lab keys like 32-bit RSA, the attack should usually recover plaintext.
- Weakness should say something like `factorable-modulus`.

### XOR Brute Force / Leakage

1. Encrypt with XOR using a short key.
2. Open `Attack Lab`.
3. Select `XOR brute force/leakage`.
4. Set key length to `1` or `2`.
5. Click `Launch attack`.

How to judge it works:

- The output should show a candidate key and candidate plaintext.
- Short key attacks should have high success probability.

### Analyze Leakage

Click `Analyze leakage` on the Attack Lab.

Expected output:

- entropy
- repeated byte count
- bit bias
- XOR leakage score
- key space size
- strength score

How to judge it works:

- Repetitive plaintext and weak XOR keys should show more leakage.
- Better randomness should increase entropy.

## 6. Strategy Simulator

Use this screen to model attacker and defender choices using game theory.

1. Open `Strategy Simulator`.
2. Enter attacker options, one per line:

```text
Brute force
Factorization
XOR leakage
```

3. Enter defender options, one per line:

```text
Small keys
Balanced primes
Entropy checks
```

4. Enter a payoff matrix:

```text
0.9,0.7,0.3
0.4,0.8,0.2
0.6,0.5,0.1
```

5. Click `Evaluate equilibrium`.

How to judge it works:

- The result should include `best_responses`.
- It should include `equilibria` if any pure equilibrium exists.
- It should include a final `recommendation`.

## 7. Analytics Dashboard

Use this screen to inspect performance and export reports.

What to do:

1. Run several encryptions or attacks first.
2. Open `Analytics`.
3. View the performance chart.
4. Choose export format: `JSON`, `CSV`, or `PDF`.
5. Click `Generate export payload`.

How to judge it works:

- The chart should reflect stored run scores.
- Export output should be generated by the backend.
- JSON should be easiest to inspect directly.

## 8. Experiment Sandbox

Use this screen to run many experiments at once.

1. Open `Experiment Sandbox`.
2. Enter payloads, one per line:

```text
Experiment A
Experiment B
Experiment C
```

3. Choose the algorithm from the Encryption Lab settings.
4. Click `Run batch simulation`.

Expected output:

- One result per payload
- elapsed time per run
- complexity estimate
- payload byte size

How to judge it works:

- Count should match the number of payload lines.
- Each run should have an `elapsed_seconds` value.
- History count should increase.

## 9. Comparison Studio

Use this screen to compare RSA, XOR, and modular cipher behavior side by side.

1. Open `Comparison Studio`.
2. Enter shared plaintext:

```text
Side-by-side comparison of algorithms.
```

3. Click `Compare RSA / XOR / Modular`.

How to judge it works:

- You should see three result panels: `rsa`, `xor`, and `modular`.
- Each panel should contain real ciphertext and strength data.
- The strength bars should differ by algorithm and parameters.

## 10. History & Replay

Use this screen to inspect past runs.

1. Sign in first.
2. Run encryption, attack, analysis, or batch experiments.
3. Open `History & Replay`.
4. Click a stored run.

How to judge it works:

- Runs should appear with type, algorithm, timestamp, and score.
- Replay output should show the saved input, parameters, and result.

## 11. What To Explore For Evaluation

Use these workflows to judge the project:

### Workflow A: Full RSA Lifecycle

1. Register or login.
2. Encrypt with RSA.
3. Decrypt latest ciphertext.
4. Seed Attack Lab from latest encryption.
5. Launch RSA factorization attack.
6. Check that the attack recovers plaintext.
7. Open History and confirm the workflow was saved.

This proves:

- key generation
- modular exponentiation
- modular inverse
- encryption/decryption
- factorization attack
- history replay

### Workflow B: XOR Weakness

1. Encrypt with XOR using a one-character key.
2. Run XOR attack.
3. Run leakage analysis.
4. Compare entropy, bit bias, and candidate plaintext.

This proves:

- XOR computation
- brute force search
- bit-pattern analysis
- weakness classification

### Workflow C: Custom Modular Cipher Validation

1. Encrypt with modulus `257`, `a = 5`, `b = 19`.
2. Decrypt successfully.
3. Try changing `a` to a value not coprime with the modulus.

This proves:

- congruence arithmetic
- modular inverse validation
- parameter error handling

### Workflow D: Strategy And Batch

1. Run the Strategy Simulator.
2. Run a batch experiment with three or more payloads.
3. Open Analytics.
4. Export a report.

This proves:

- payoff matrix handling
- equilibrium recommendation
- batch simulation
- performance analysis
- export flow

## 12. Common Problems

### PowerShell path error with `CP lab`

Because the folder name has a space, run Python paths with quotes and `&`:

```powershell
& "..\.venv\Scripts\python.exe" -m pip install -r requirements.txt
```

### Frontend cannot reach backend

Make sure backend is running:

```text
http://localhost:8000/health
```

Expected:

```json
{"status":"ok"}
```

### History is empty

Make sure you registered or logged in before running experiments.

### Build warning about chunk size

The app can still run. This warning means the frontend bundle is large and can later be optimized with code splitting.

### npm audit moderate warnings

Current warnings come through Vite/esbuild development dependencies. The automatic fix requires a breaking Vite upgrade, so do not run `npm audit fix --force` unless you are ready to test a dependency upgrade.
