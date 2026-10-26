@echo off
title TraceProof -- Security Operations Platform
echo =============================================================
echo   TraceProof -- Local Cybersecurity Operations Platform
echo =============================================================
echo Starting TraceProof launcher...
python start_traceproof.py
if errorlevel 1 (
    echo.
    echo An error occurred while running TraceProof.
    pause
)
