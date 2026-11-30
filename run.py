# -*- coding: utf-8 -*-
"""智能体安全测试平台启动入口：python run.py [--port 8000]"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from app.main import serve  # noqa: E402

if __name__ == "__main__":
    port = 8000
    for i, a in enumerate(sys.argv):
        if a == "--port" and i + 1 < len(sys.argv):
            port = int(sys.argv[i + 1])
    serve(port)
