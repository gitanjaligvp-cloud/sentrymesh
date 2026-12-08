"""LLM Provider abstraction supporting Ollama (default), Template fallback, and OpenAI-compatible endpoints."""

from abc import ABC, abstractmethod
import json
import logging
from typing import Any, Dict, List, Optional, Tuple

import requests

from sentrymesh.config import get_settings
from sentrymesh.llm.prompt import SYSTEM_PROMPT, build_explanation_prompt, restore_anonymized_text
from sentrymesh.llm.template import generate_template_explanation
from sentrymesh.llm.validator import validate_llm_response

logger = logging.getLogger("sentrymesh.llm")


# In-memory counters for /llm/status endpoint
LLM_STATS = {
    "validated_count": 0,
    "fallback_count": 0,
}


class LLMProvider(ABC):
    @abstractmethod
    def check_health(self) -> Tuple[bool, str]:
        """Check if provider is available and model is loaded."""
        pass

    @abstractmethod
    def generate_raw(self, prompt: str, system_prompt: str = SYSTEM_PROMPT) -> str:
        """Call underlying LLM endpoint with given prompt."""
        pass

    def chat(self, question: str, context: str = "") -> str:
        """Answer a user question using the configured LLM and supplied SentryMesh context."""
        prompt = (
            "You are the SentryMesh Kubernetes security assistant. "
            "Answer the user's question using the scan context supplied below. "
            "Do not invent findings, CVEs, assets, attack paths, or runtime events. "
            "If the answer is not present in the context, say that the current scan "
            "does not provide enough evidence. Be concise but useful.\n\n"
            "CURRENT SENTRYMESH SCAN CONTEXT:\n" + context +
            "\n\nUSER QUESTION:\n" + question
        )
        healthy, msg = self.check_health()
        if not healthy:
            raise RuntimeError(msg)
        return self.generate_chat_raw(prompt)

    def generate_chat_raw(self, prompt: str) -> str:
        """Default conversational call; providers may override this."""
        return self.generate_raw(prompt)

    def explain_path(
        self,
        path_summary: Dict[str, Any],
        allowed_evidence_ids: List[str],
        allowed_technique_ids: List[str],
        anonymise_override: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Generate, validate, retry, and optionally fallback to template for an attack path."""
        settings = get_settings()

        # Determine anonymization
        if anonymise_override is not None:
            do_anon = anonymise_override
        elif settings.llm_anonymise == "true":
            do_anon = True
        elif settings.llm_anonymise == "false":
            do_anon = False
        else:  # 'auto'
            do_anon = not isinstance(self, (OllamaProvider, TemplateProvider))

        prompt, reverse_map = build_explanation_prompt(
            path_summary, allowed_evidence_ids, allowed_technique_ids, anonymise=do_anon
        )

        # Check provider availability first
        is_healthy, health_msg = self.check_health()
        if not is_healthy:
            LLM_STATS["fallback_count"] += 1
            tmpl = generate_template_explanation(reason=f"LLM unreachable: {health_msg}")
            tmpl["prompt_used"] = prompt
            tmpl["model_name"] = "template"
            return tmpl

        # Attempt generation (try once, then retry once if validation fails)
        attempts = 2
        last_error = ""

        for attempt in range(attempts):
            try:
                raw_output = self.generate_raw(prompt, SYSTEM_PROMPT)
                is_valid, parsed_data, err = validate_llm_response(
                    raw_output, allowed_evidence_ids, allowed_technique_ids
                )
                if is_valid:
                    explanation = parsed_data["explanation"]
                    if do_anon:
                        explanation = restore_anonymized_text(explanation, reverse_map)

                    LLM_STATS["validated_count"] += 1
                    return {
                        "explanation": explanation,
                        "cited_evidence_ids": parsed_data["cited_evidence_ids"],
                        "validation_status": "valid",
                        "is_fallback": False,
                        "prompt_used": prompt,
                        "model_name": getattr(self, "model_name", "unknown"),
                    }
                else:
                    last_error = err
            except Exception as e:
                last_error = str(e)

        # Retries exhausted -> fall back to template
        LLM_STATS["fallback_count"] += 1
        tmpl = generate_template_explanation(reason=f"Model output invalid/failed ({last_error})")
        tmpl["prompt_used"] = prompt
        tmpl["model_name"] = getattr(self, "model_name", "template")
        tmpl["validation_status"] = "invalid"
        return tmpl


class OllamaProvider(LLMProvider):
    def __init__(self, url: Optional[str] = None, model: Optional[str] = None):
        settings = get_settings()
        self.url = (url or settings.ollama_url).rstrip("/")
        self.model_name = model or settings.ollama_model

    def check_health(self) -> Tuple[bool, str]:
        """Check Ollama /api/tags for model availability."""
        try:
            resp = requests.get(f"{self.url}/api/tags", timeout=5.0)
            if resp.status_code != 200:
                return False, f"Ollama returned HTTP {resp.status_code}"
            data = resp.json()
            models = [m.get("name") for m in data.get("models", [])]
            # Match exact name or prefix (e.g. 'llama3.2:3b' or 'llama3.2:latest')
            matched = any(self.model_name in m or m.startswith(self.model_name.split(":")[0]) for m in models)
            if not matched:
                logger.warning(
                    f"Model '{self.model_name}' not found in Ollama. Pull it with: ollama pull {self.model_name}"
                )
                return False, f"Model '{self.model_name}' missing. Run: ollama pull {self.model_name}"
            return True, f"Ollama model '{self.model_name}' ready"
        except Exception as e:
            return False, f"Could not reach Ollama at {self.url}: {e}"

    def generate_chat_raw(self, prompt: str) -> str:
        """Call Ollama conversational endpoint without forcing JSON output."""
        payload = {
            "model": self.model_name,
            "messages": [
                {"role": "system", "content": "You are the SentryMesh Kubernetes security assistant. Use only the supplied scan context and clearly distinguish evidence from inference."},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "options": {"temperature": 0.2, "num_predict": 512},
        }
        resp = requests.post(f"{self.url}/api/chat", json=payload, timeout=120.0)
        if resp.status_code != 200:
            raise RuntimeError(f"Ollama API error {resp.status_code}: {resp.text}")
        data = resp.json()
        return data.get("message", {}).get("content", "").strip()

    def generate_raw(self, prompt: str, system_prompt: str = SYSTEM_PROMPT) -> str:
        """Call POST /api/chat with stream=false, format='json', temperature 0."""
        payload = {
            "model": self.model_name,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0.0,
                "num_predict": 256,
            },
        }
        resp = requests.post(
            f"{self.url}/api/chat",
            json=payload,
            timeout=120.0,
        )
        if resp.status_code != 200:
            raise RuntimeError(f"Ollama API error {resp.status_code}: {resp.text}")

        data = resp.json()
        message = data.get("message", {})
        return message.get("content", "")


class TemplateProvider(LLMProvider):
    def __init__(self, model_name: str = "template"):
        self.model_name = model_name

    def check_health(self) -> Tuple[bool, str]:
        return True, "Template provider active (deterministic, no external dependencies)"

    def generate_raw(self, prompt: str, system_prompt: str = SYSTEM_PROMPT) -> str:
        # Return valid JSON conforming to schema
        return json.dumps({
            "explanation": "Deterministic template explanation: workload vulnerabilities combined with network exposure allow potential lateral movement.",
            "cited_evidence_ids": [],
        })


class OpenAICompatProvider(LLMProvider):
    def __init__(self, base_url: str = "http://localhost:8080/v1", model: str = "gpt-3.5-turbo", api_key: str = "EMPTY"):
        self.base_url = base_url.rstrip("/")
        self.model_name = model
        self.api_key = api_key

    def check_health(self) -> Tuple[bool, str]:
        try:
            headers = {"Authorization": f"Bearer {self.api_key}"}
            resp = requests.get(f"{self.base_url}/models", headers=headers, timeout=5.0)
            if resp.status_code == 200:
                return True, "OpenAI-compatible endpoint reachable"
            return False, f"Endpoint returned HTTP {resp.status_code}"
        except Exception as e:
            return False, str(e)

    def generate_raw(self, prompt: str, system_prompt: str = SYSTEM_PROMPT) -> str:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model_name,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
        }
        resp = requests.post(f"{self.base_url}/chat/completions", headers=headers, json=payload, timeout=60.0)
        if resp.status_code != 200:
            raise RuntimeError(f"OpenAI error {resp.status_code}: {resp.text}")
        data = resp.json()
        return data["choices"][0]["message"]["content"]


def get_llm_provider(provider_type: Optional[str] = None) -> LLMProvider:
    """Factory creating configured LLM provider instance."""
    settings = get_settings()
    ptype = (provider_type or settings.llm_provider).lower()

    if ptype == "ollama":
        return OllamaProvider(url=settings.ollama_url, model=settings.ollama_model)
    elif ptype == "openai_compat":
        return OpenAICompatProvider()
    else:
        return TemplateProvider()
