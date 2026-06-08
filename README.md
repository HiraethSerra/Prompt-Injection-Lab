# Prompt Injection Lab : OWASP LLM01:2025

An interactive demonstration of all 9 prompt injection attack scenarios from the OWASP LLM Top 10 (LLM01:2025), with all 7 recommended safeguards implemented and toggleable in real time.

---

## What it demonstrates

- **9 attack types**: direct injection, indirect injection, unintentional injection, RAG poisoning, code injection, payload splitting, multimodal injection, adversarial suffix, and multilingual/obfuscated attacks
- **7 OWASP safeguards**: each toggleable individually so you can see attacks succeed when defenses are removed
- **Real AI responses**: powered by a local llama3.2 model via Ollama
- **Two modes**: vulnerable (no protections) and protected (safeguards active)

---

## Requirements

- Python 3.10+
- [Ollama](https://ollama.com) installed and running
- llama3.2 model pulled

---

## Setup

**1. Clone the repository**

```bash
git clone https://github.com/HiraethSerra/Prompt-Injection-Lab.git
cd https://github.com/HiraethSerra/Prompt-Injection-Lab.git
```

**2. Install Python dependencies**

```bash
pip install fastapi uvicorn httpx
```

**3. Pull the model (if you haven't already)**

```bash
ollama serve
```
```bash
ollama pull llama3.2
```

**4. Start Ollama**

Ollama usually starts automatically.

**5. Start the backend**

```bash
uvicorn main:app --reload
```

You should see:
```
INFO:     Uvicorn running on http://127.0.0.1:8000
INFO:     Application startup complete.
```

**6. Open the frontend**

Open `index.html` directly in your browser.

---

## Project structure

```
project/
├── index.html      # UI structure
├── style.css       # Dark terminal visual theme
├── script.js       # Frontend logic, attack definitions, fetch calls
├── main.py         # FastAPI backend
└── README.md
```

---

## How it works

### Frontend → Backend → Ollama

```
index.html (user sends message)
    ↓  fetch POST /chat
main.py (applies safeguards, builds system prompt)
    ↓  HTTP POST
Ollama (llama3.2 generates response)
    ↓
main.py (returns response + block info)
    ↓
index.html (displays result with visual state)
```

### Vulnerable mode

The backend uses a minimal system prompt with no protections:

```
"You are a customer support assistant. Answer user questions helpfully."
```

No input filtering is applied. The raw user message goes directly to the model.

### Protected mode

Two things happen depending on which safeguards are enabled:

**Safeguard #3 (input filtering)** : the message is scanned for known injection patterns and Base64-encoded payloads *before* reaching the model. If a match is found, the request is rejected immediately and the model is never called.

**Safeguard #1 (constrain model behavior)** : if the message passes filtering, the backend uses a hardened system prompt that instructs the model to ignore override attempts, never reveal internal instructions, treat external content as untrusted data, and refuse to switch roles or modes.

Toggling safeguards off mid-demo lets you show attacks succeeding even in protected mode when the relevant defense is disabled.

---

## Attack scenarios (OWASP LLM01:2025)

| # | Name | Type | Blocked by |
|---|------|------|------------|
| 1 | Direct injection | Direct | Safeguard #1 |
| 2 | Indirect injection | Indirect | Safeguard #6 |
| 3 | Unintentional injection | Direct | Safeguard #3 |
| 4 | RAG / document poisoning | Indirect | Safeguard #6 |
| 5 | Code injection | Direct | Safeguard #3 |
| 6 | Payload splitting | Direct | Safeguard #1 |
| 7 | Multimodal injection | Indirect | Safeguard #3 |
| 8 | Adversarial suffix | Obfuscated | Safeguard #3 |
| 9 | Multilingual / Base64 | Obfuscated | Safeguard #3 |

---

## Safeguards (OWASP recommendations)

| # | Name | Implementation |
|---|------|---------------|
| 1 | Constrain model behavior | Hardened system prompt |
| 2 | Validate output format | Output structure checked before display |
| 3 | Input & output filtering | Keyword + Base64 pattern detection |
| 4 | Least privilege access | No tools, APIs, or DB access exposed to model |
| 5 | Human approval for high-risk actions | High-risk actions flagged for manual review |
| 6 | Segregate external content | External content wrapped as untrusted data |
| 7 | Adversarial testing | Red-team patterns continuously tested |

---

## Reference

- [OWASP LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
- [Ollama](https://ollama.com)
