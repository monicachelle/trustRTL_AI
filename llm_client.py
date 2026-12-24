"""
Thin wrapper around the Llama 3.1 endpoint.

Paper (Section VI-A): Llama 3.1 was called through the Groq Client library with the
Table 4 settings (temperature 1.0, top-p 1.0, ~32k max output). One user message, no
system message (the paper shows no system prompt).
"""
import time
from dataclasses import dataclass

import config


@dataclass
class LLMResult:
    text: str
    latency_s: float
    prompt_tokens: int | None
    completion_tokens: int | None
    model: str
    done_reason: str | None = None


class LlamaClient:
    def __init__(self):
        self.model = config.MODEL_NAME
        if config.BACKEND == "ollama":
            self.client = None
            return
        if not config.API_KEY:
            raise SystemExit("LLM_API_KEY is empty - copy .env.example to .env and fill it in.")
        if config.BACKEND == "groq":
            from groq import Groq  # paper's client library
            self.client = Groq(api_key=config.API_KEY)
        elif config.BACKEND == "openai":
            from openai import OpenAI  # OpenAI-compatible endpoint (OpenRouter / DeepInfra / Ollama)
            self.client = OpenAI(api_key=config.API_KEY, base_url=config.OPENAI_BASE_URL)
        else:
            raise SystemExit(f"Unknown LLM_BACKEND '{config.BACKEND}' (use 'ollama', 'openai' or 'groq').")

    def _chat_ollama(self, prompt: str, temperature=None, schema=None) -> LLMResult:
        import json
        import urllib.error
        import urllib.request
        payload = {
            "model": self.model, "stream": False,
            # keep the model in memory between analyses (default is 5 min) - avoids reload time
            "keep_alive": config.OLLAMA_KEEP_ALIVE,
            "messages": [{"role": "user", "content": prompt}],
            "options": {"temperature": config.TEMPERATURE if temperature is None else temperature,
                        "top_p": config.TOP_P,
                        "num_predict": config.MAX_OUTPUT_TOKENS, "num_ctx": config.OLLAMA_NUM_CTX},
        }
        if schema is not None:
            payload["format"] = schema   # Ollama structured output: answer must match this JSON schema
        body = json.dumps(payload).encode()
        req = urllib.request.Request(config.OLLAMA_URL + "/api/chat", data=body,
                                     headers={"Content-Type": "application/json"})
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=3600) as r:
                data = json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Ollama error {e.code}: {e.read().decode()[:300]} "
                               f"(did you run 'ollama pull {self.model}'?)") from None
        except urllib.error.URLError as e:
            raise RuntimeError(f"Cannot reach Ollama at {config.OLLAMA_URL} ({e.reason}). "
                               "Is the Ollama app running?") from None
        latency = time.perf_counter() - t0
        pt = data.get("prompt_eval_count")
        if pt and pt >= config.OLLAMA_NUM_CTX - 1:
            print(f"WARNING: prompt filled the whole context window ({pt} tokens) - raise OLLAMA_NUM_CTX in .env")
        return LLMResult(text=(data.get("message") or {}).get("content", ""), latency_s=latency,
                         prompt_tokens=pt, completion_tokens=data.get("eval_count"),
                         model=data.get("model", self.model), done_reason=data.get("done_reason"))

    def unload(self, model: str | None = None) -> None:
        """Ollama only: drop a model from RAM now instead of waiting for keep_alive to expire.
        Used between ensemble stages so the next model does not have to share 12 GB with it."""
        if config.BACKEND != "ollama":
            return
        import json
        import urllib.request
        body = json.dumps({"model": model or self.model, "keep_alive": 0}).encode()
        req = urllib.request.Request(config.OLLAMA_URL + "/api/generate", data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=120).read()
        except Exception:
            pass  # best effort: Ollama evicts it anyway when memory runs short

    def chat(self, prompt: str, temperature=None, schema=None) -> LLMResult:
        """temperature/schema are only set in enhanced mode; paper mode uses the Table 4 values."""
        if config.BACKEND == "ollama":
            return self._chat_ollama(prompt, temperature, schema)
        t0 = time.perf_counter()
        kw = dict(model=self.model, messages=[{"role": "user", "content": prompt}],
                  temperature=config.TEMPERATURE if temperature is None else temperature,
                  top_p=config.TOP_P, max_tokens=config.MAX_OUTPUT_TOKENS)
        if schema is not None:
            try:
                resp = self.client.chat.completions.create(**kw, response_format={"type": "json_object"})
            except Exception:  # some free endpoints do not support JSON mode - fall back silently
                resp = self.client.chat.completions.create(**kw)
        else:
            resp = self.client.chat.completions.create(**kw)
        latency = time.perf_counter() - t0
        usage = getattr(resp, "usage", None)
        return LLMResult(
            text=resp.choices[0].message.content or "",
            latency_s=latency,
            prompt_tokens=getattr(usage, "prompt_tokens", None) if usage else None,
            completion_tokens=getattr(usage, "completion_tokens", None) if usage else None,
            model=getattr(resp, "model", self.model),
            done_reason=getattr(resp.choices[0], "finish_reason", None),
        )
