FROM python:3.12-slim
WORKDIR /app
COPY agent_vault_cli.py test_agent_vault_cli.py SKILL.md README.md LICENSE ./
RUN python3 test_agent_vault_cli.py
ENTRYPOINT ["python3", "/app/agent_vault_cli.py", "mcp"]
