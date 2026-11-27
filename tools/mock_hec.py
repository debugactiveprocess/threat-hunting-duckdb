"""Simulador mínimo do Splunk HTTP Event Collector (HEC), para testar o envio
dos achados sem um Splunk de verdade.

Uso:
  python3 tools/mock_hec.py                 # escuta em 127.0.0.1:8088, token TESTTOKEN
  python3 tools/mock_hec.py --porta 9000 --token outro

Em outro terminal:
  export SPLUNK_HEC_URL=http://127.0.0.1:8088 SPLUNK_HEC_TOKEN=TESTTOKEN

Cada evento aceito é gravado em hec_recebidos.jsonl na pasta atual.
"""
import argparse
import http.server
import json

CAMPOS = {"time", "host", "source", "sourcetype", "index", "event"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--porta", type=int, default=8088)
    ap.add_argument("--token", default="TESTTOKEN")
    ap.add_argument("--saida", default="hec_recebidos.jsonl")
    args = ap.parse_args()

    class Handler(http.server.BaseHTTPRequestHandler):
        def responder(self, code, corpo):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(corpo).encode())

        def do_POST(self):
            if self.path != "/services/collector/event":
                return self.responder(404, {"text": "The requested URL was not found", "code": 404})
            if self.headers.get("Authorization") != f"Splunk {args.token}":
                return self.responder(401, {"text": "Invalid token", "code": 4})
            corpo = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8")
            try:
                eventos = [json.loads(linha) for linha in corpo.splitlines() if linha.strip()]
            except json.JSONDecodeError:
                return self.responder(400, {"text": "Invalid data format", "code": 6})
            faltando = [sorted(CAMPOS - set(e)) for e in eventos if not CAMPOS <= set(e)]
            if faltando:
                return self.responder(400, {"text": f"Campos ausentes: {faltando[0]}", "code": 6})
            with open(args.saida, "a", encoding="utf-8") as f:
                for e in eventos:
                    f.write(json.dumps(e, ensure_ascii=False) + "\n")
            print(f"recebidos {len(eventos)} eventos (index={eventos[0]['index']})", flush=True)
            self.responder(200, {"text": "Success", "code": 0})

        def log_message(self, *a):
            pass

    print(f"HEC simulado em http://127.0.0.1:{args.porta}/services/collector/event (token {args.token})")
    http.server.HTTPServer(("127.0.0.1", args.porta), Handler).serve_forever()


if __name__ == "__main__":
    main()
