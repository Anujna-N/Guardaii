Developed an AI reverse proxy gateway that sits between client applications and Large Language Models (LLMs) to improve security and performance.
Implemented prompt injection and sensitive data (PII) detection to block unsafe requests before reaching the AI model.
Added an in-memory caching mechanism to reduce repeated API calls, improve response time, and lower API costs.
Built a real-time monitoring dashboard using Streamlit to visualize request statistics, cache hit rate, latency, blocked attacks, and estimated API savings.
Designed the system to support both a mock AI engine for offline testing and live OpenAI API integration.
User
   │
   ▼
GuardRail-X (FastAPI)
   │
   ├── Security Check
   ├── Cache Check
   ├── Telemetry Logging
   ▼
OpenAI API / Mock AI
   │
   ▼
Response
