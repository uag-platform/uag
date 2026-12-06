"""DynamicDependencyGraph — live component topology & blast-radius calculation."""

from __future__ import annotations

from collections import deque
from typing import Any

from uag.core.models import ComponentState, DependencyEdge


class DynamicDependencyGraph:
    """Maintains live service topology, dependencies, and impact blast radius."""

    def __init__(self) -> None:
        self._components: dict[str, ComponentState] = {}
        self._edges: list[DependencyEdge] = []

    def update(
        self, components: list[ComponentState], edges: list[DependencyEdge]
    ) -> None:
        self._components = {c.component_id: c.model_copy(deep=True) for c in components}
        self._edges = [e.model_copy(deep=True) for e in edges]

    def get_component(self, component_id: str) -> ComponentState | None:
        return self._components.get(component_id)

    def list_components(self) -> list[ComponentState]:
        return list(self._components.values())

    def list_edges(self) -> list[DependencyEdge]:
        return list(self._edges)

    def get_dependencies(self, component_id: str) -> list[str]:
        """Components that `component_id` directly depends on."""
        return [e.target_id for e in self._edges if e.source_id == component_id]

    def get_dependents(self, component_id: str) -> list[str]:
        """Components that directly depend on `component_id`."""
        return [e.source_id for e in self._edges if e.target_id == component_id]

    def blast_radius(self, component_id: str) -> list[str]:
        """Transitive set of upstream components affected if `component_id` fails/isolates."""
        visited: set[str] = set()
        queue: deque[str] = deque(self.get_dependents(component_id))
        ordered: list[str] = []

        while queue:
            dep = queue.popleft()
            if dep in visited or dep == component_id:
                continue
            visited.add(dep)
            ordered.append(dep)
            for parent in self.get_dependents(dep):
                if parent not in visited:
                    queue.append(parent)
        return ordered

    def to_dict(self) -> dict[str, Any]:
        return {
            "components": [c.model_dump(mode="json") for c in self._components.values()],
            "edges": [e.model_dump(mode="json") for e in self._edges],
        }
