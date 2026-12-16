"""Configuration and persistent Chroma memory with synchronous storage operations."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import math
from pathlib import Path
from typing import Any

import yaml

from secd.schemas import MemoryPattern

DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "configs/default.yaml"
EmbeddingFunction = Callable[[list[str]], Sequence[Sequence[float]]]


def load_config(config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Load packaged defaults or a complete caller-supplied configuration."""
    if config is not None:
        return dict(config)
    with DEFAULT_CONFIG.open(encoding="utf-8") as file:
        return yaml.safe_load(file)


def project_path(value: str | Path) -> Path:
    path = Path(value)
    return path.expanduser().resolve()


class MemoryBank:
    """Keep a fixed embedding space and cosine metric for each collection.

    The default MiniLM embedder may download its model on first use. Custom
    embedders require a stable embedding_id. Use a new collection when the
    embedding model or preprocessing changes."""

    def __init__(
        self,
        config: Mapping[str, Any] | None = None,
        *,
        embedding_function: EmbeddingFunction | None = None,
        embedding_id: str | None = None,
    ) -> None:
        import chromadb
        from chromadb.utils.embedding_functions import DefaultEmbeddingFunction

        settings = load_config(config)["evolution"]
        self.threshold = float(settings["similarity_threshold"])
        self.top_k = int(settings["rag_top_k"])
        if not -1 <= self.threshold <= 1 or self.top_k < 1:
            raise ValueError(
                "similarity_threshold must be in [-1, 1] and rag_top_k must be positive"
            )
        if settings["distance_metric"] != "cosine":
            raise ValueError("The memory bank requires cosine distance")
        if embedding_function is None:
            self.embed = DefaultEmbeddingFunction()
            embedding_id = "chroma/all-MiniLM-L6-v2"
        else:
            if not embedding_id:
                raise ValueError("A custom embedding function requires embedding_id")
            self.embed = embedding_function

        self.client = chromadb.PersistentClient(
            path=str(project_path(settings["memory_db_path"]))
        )
        self.collection = self.client.get_or_create_collection(
            name=settings["collection_name"],
            configuration={"hnsw": {"space": "cosine"}},
            metadata={"secd:embedding_id": embedding_id},
            embedding_function=None,  # Compute vectors explicitly to keep the configured embedding space consistent.
        )
        actual = self.collection.configuration.get("hnsw") or {}
        if actual.get("space") != "cosine":
            raise ValueError(
                "The existing collection does not use cosine distance; migrate it or use a new collection"
            )
        if (self.collection.metadata or {}).get("secd:embedding_id") != embedding_id:
            raise ValueError(
                "The existing collection uses a different embedding model; use a separate collection"
            )

    def _vector(self, text: str) -> list[list[float]]:
        vectors = self.embed([text])
        if len(vectors) != 1:
            raise ValueError(
                "The embedder must return exactly one vector for one input"
            )
        vector = [float(x) for x in vectors[0]]
        if not vector or not all(math.isfinite(x) for x in vector) or not any(vector):
            raise ValueError(
                "Cosine retrieval requires a nonempty, finite, nonzero vector"
            )
        # L2-normalize the embedding vector for unit-sphere cosine similarity retrieval.
        norm = math.sqrt(sum(x * x for x in vector))
        return [[x / norm for x in vector]]

    def save_pattern(
        self, pattern: MemoryPattern, *, key_text: str | None = None
    ) -> None:
        """Upsert idempotently by pattern_id using the initial observation embedding as key."""
        pattern = MemoryPattern.model_validate(pattern.model_dump())
        embedding_source = (
            key_text.strip()
            if isinstance(key_text, str) and key_text.strip()
            else pattern.trigger_context.strip()
        )
        if not embedding_source or not pattern.suggested_strategy.strip():
            raise ValueError("Pattern text cannot consist only of whitespace")
        self.collection.upsert(
            ids=[pattern.pattern_id],
            documents=[embedding_source],
            embeddings=self._vector(embedding_source),
            metadatas=[{"pattern_json": pattern.model_dump_json()}],
        )

    def retrieve(
        self, current_dom_text: str, top_k: int | None = None
    ) -> list[MemoryPattern]:
        """Return up to top_k nearest neighbors meeting the configured cosine threshold."""
        count = self.collection.count()
        limit = self.top_k if top_k is None else top_k
        if type(limit) is not int or limit < 1:
            raise ValueError("top_k must be a positive integer")
        if not current_dom_text.strip() or count == 0:
            return []
        result = self.collection.query(
            query_embeddings=self._vector(current_dom_text),
            n_results=min(limit, count),
            include=["distances", "metadatas"],
        )
        ranked = sorted(
            (
                entry
                for entry in zip(
                    result["ids"][0], result["distances"][0], result["metadatas"][0]
                )
                if math.isfinite(entry[1])
            ),
            key=lambda entry: entry[1],
        )
        selected = [entry for entry in ranked if 1.0 - entry[1] >= self.threshold]
        patterns: list[MemoryPattern] = []
        for key, _, metadata in selected:
            pattern = MemoryPattern.model_validate_json(metadata["pattern_json"])
            if pattern.pattern_id != key:
                raise ValueError("Chroma record ID does not match pattern_id")
            patterns.append(pattern)
        return patterns
