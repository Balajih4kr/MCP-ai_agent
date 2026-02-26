#!/usr/bin/env bash
# simulate_attacks.sh - Test scripts for MCP Threat Agent

TARGET="http://localhost:9000"

echo "--- Simulating Web Attacks on E-commerce Store ---"

echo "[1] Simulating XSS Attack..."
curl -s -G --data-urlencode "q=<script>alert('XSS')</script>" "$TARGET/" > /dev/null
echo "Done."

echo "[2] Simulating SQL Injection..."
curl -s -G --data-urlencode "q=' UNION SELECT null,null,null,null--" "$TARGET/" > /dev/null
echo "Done."

echo "[3] Simulating Path Traversal..."
curl -s -G --data-urlencode "q=../../../../etc/passwd" "$TARGET/" > /dev/null
echo "Done."

echo "[4] Simulating Brute Force Attack (5 attempts)..."
for i in {1..5}; do
    curl -s -X POST -d "username=admin&password=wrongpass$i" "$TARGET/login" > /dev/null
    echo -n "."
    sleep 0.2
done
echo "Done."

echo ""
echo "--- Simulations complete. Check the MCP Dashboard to see detections! ---"
