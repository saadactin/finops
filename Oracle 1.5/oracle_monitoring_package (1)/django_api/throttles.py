from rest_framework.throttling import SimpleRateThrottle


class AgentIngestThrottle(SimpleRateThrottle):
    scope = "agent_ingest"

    def get_cache_key(self, request, view):
        agent_name = request.data.get("agent_name") if isinstance(request.data, dict) else None
        ident = agent_name or self.get_ident(request)
        return self.cache_format % {"scope": self.scope, "ident": ident}
