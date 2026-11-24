"""Configurable LLM client. Two wire protocols cover hosted and local models:

  openai_compat  POST {base_url}/chat/completions  (OpenAI, Ollama, vLLM, llama.cpp server, LM Studio ...)
  anthropic      POST {base_url}/v1/messages       (Anthropic Messages API)

Model output is untrusted text. It is parsed and validated, never executed.
"""
import json
import os
import re
import urllib.error
import urllib.request


class LLMError(Exception):
    pass


class LLM:
    def __init__(self, provider, base_url, model, api_key=None, timeout=120, max_tokens=4096):
        if provider not in ("openai_compat", "anthropic"):
            raise ValueError("unknown llm provider %r" % provider)
        self.provider, self.base_url, self.model = provider, base_url.rstrip("/"), model
        self.api_key, self.timeout, self.max_tokens = api_key, timeout, max_tokens

    @classmethod
    def from_config(cls, cfg):
        if not cfg or not cfg.get("provider"):
            return None
        key = os.environ.get("AEGIS_LLM_API_KEY") or cfg.get("api_key")
        return cls(cfg["provider"], cfg["base_url"], cfg["model"], key, cfg.get("timeout", 120), cfg.get("max_tokens", 4096))

    def _post(self, url, headers, body):
        req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise LLMError("llm http %d: %s" % (e.code, e.read()[:300].decode("utf-8", "replace"))) from e
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            raise LLMError("llm request failed: %s" % e) from e

    def complete(self, system, user):
        if self.provider == "openai_compat":
            h = {"Authorization": "Bearer " + self.api_key} if self.api_key else {}
            r = self._post(self.base_url + "/chat/completions", h, {
                "model": self.model, "max_tokens": self.max_tokens, "temperature": 0,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]})
            try:
                return r["choices"][0]["message"]["content"]
            except (KeyError, IndexError, TypeError) as e:
                raise LLMError("unexpected openai_compat response shape") from e
        h = {"anthropic-version": "2023-06-01"}
        if self.api_key:
            h["x-api-key"] = self.api_key
        r = self._post(self.base_url + "/v1/messages", h, {
            "model": self.model, "max_tokens": self.max_tokens, "system": system,
            "messages": [{"role": "user", "content": user}]})
        try:
            return "".join(b["text"] for b in r["content"] if b.get("type") == "text")
        except (KeyError, TypeError) as e:
            raise LLMError("unexpected anthropic response shape") from e

    def complete_json(self, system, user):
        text = self.complete(system + "\nReply with a single JSON object and nothing else.", user)
        m = re.search(r"\{.*\}", text, re.S)
        if not m:
            raise LLMError("model returned no JSON object")
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError as e:
            raise LLMError("model returned invalid JSON: %s" % e) from e
