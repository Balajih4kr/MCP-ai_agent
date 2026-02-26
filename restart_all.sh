#!/bin/bash
# Restart everything script

echo "Stopping existing services..."
pkill -f "main.py"
pkill -f "dashboard/server.py"
pkill -f "app.py"

sleep 2

echo "Starting MCP Threat Agent..."
cd /root/.gemini/antigravity/scratch/mcp-threat-agent
# Load .env into current shell for starting the process
export $(grep -v '^#' .env | xargs)
nohup ./venv/bin/python main.py > storage/agent_stdout.log 2>&1 &

echo "Starting MCP Dashboard..."
nohup ./venv/bin/python dashboard/server.py > storage/dashboard_stdout.log 2>&1 &

echo "Starting E-commerce Demo..."
cd /root/.gemini/antigravity/scratch/ecommerce-demo
nohup /root/.gemini/antigravity/scratch/mcp-threat-agent/venv/bin/python app.py > logs/app.out 2>&1 &

echo "Services started."
ps aux | grep -E "main.py|server.py|app.py"
