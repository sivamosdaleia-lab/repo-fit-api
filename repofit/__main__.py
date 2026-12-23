"""Local HTTP API and CLI. Standard library only."""
import argparse
import json
import os
import time
from collections import OrderedDict, deque
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from .core import CRITERIA, VERSION, RepoError, evaluate, parse_criteria, parse_repo

def spec():
    return {"openapi":"3.1.0","info":{"title":"RepoFit","version":VERSION},
        "paths":{
            "/health":{"get":{"responses":{"200":{"description":"Local service running"}}}},
            "/v1/criteria":{"get":{"responses":{"200":{"description":"Supported requirements"}}}},
            "/v1/evaluate":{"get":{"parameters":[
                {"name":"repo","in":"query","required":True,"schema":{"type":"string"}},
                {"name":"criteria","in":"query","schema":{"type":"string","description":"Comma-separated criteria. Security always included."}}
            ],"responses":{"200":{"description":"Evidence-based result"},"400":{"description":"Invalid input"},
                           "404":{"description":"Repository unavailable"},"429":{"description":"Local budget exhausted"},
                           "502":{"description":"Upstream failure"},"503":{"description":"Upstream budget/restriction"}}}}
        }}
class Service:
    def __init__(self, token=None, scanner=None, evaluator=evaluate):
        self.token=token
        self.scanner=scanner
        self.evaluator=evaluator
        self.cache=OrderedDict()
        self.requests=deque()

    def get(self, repo, criteria):
        key=(repo.lower(),criteria)
        now=time.monotonic()
        if key in self.cache:
            expires,report=self.cache[key]
            if expires>now:
                self.cache.move_to_end(key)
                return report
            del self.cache[key]
        while self.requests and self.requests[0]<=now-3600:
            self.requests.popleft()
        # One full scan can use 27 upstream API calls. Keep unauthenticated
        # misses to two/hour; respect upstream enforcement for other traffic.
        limit=2 if not self.token else 20
        if len(self.requests)>=limit:
            raise RepoError("Local uncached evaluation budget exhausted; try again later",429)
        self.requests.append(now)
        report=self.evaluator(repo,criteria,token=self.token,scanner_path=self.scanner)
        self.cache[key]=(now+900,report)
        while len(self.cache)>64:
            self.cache.popitem(last=False)
        return report

def make_handler(service):
    class Handler(BaseHTTPRequestHandler):
        server_version="RepoFit"
        def log_message(self, fmt, *args):
            # Avoid logging URLs or request contents.
            pass
        def do_GET(self):
            try:
                if len(self.path)>2048:
                    raise RepoError("Request too long",414)
                url=urlsplit(self.path)
                if url.path=="/health":
                    self.send_json(200,{"status":"ok","version":VERSION})
                elif url.path=="/v1/criteria":
                    self.send_json(200,{"criteria":list(CRITERIA),"mandatory":["security_screening"]})
                elif url.path=="/openapi.json":
                    self.send_json(200,spec())
                elif url.path=="/v1/evaluate":
                    q=parse_qs(url.query,max_num_fields=4)
                    if set(q)-{"repo","criteria"} or any(len(v)!=1 for v in q.values()):
                        raise RepoError("Invalid query parameters",400)
                    repo=parse_repo(q.get("repo",[""])[0])
                    criteria=parse_criteria(q.get("criteria",[None])[0])
                    self.send_json(200,service.get(repo,criteria))
                else:
                    self.send_json(404,{"error":"Not found"})
            except RepoError as exc:
                self.send_json(exc.status,{"error":str(exc)})
            except ValueError:
                self.send_json(400,{"error":"Invalid request"})
            except Exception:
                self.send_json(500,{"error":"Internal evaluation error"})
        def send_json(self,status,payload):
            body=json.dumps(payload,ensure_ascii=True,indent=2).encode()
            self.send_response(status)
            self.send_header("Content-Type","application/json; charset=utf-8")
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.end_headers()
            self.wfile.write(body)
    return Handler

def main():
    parser=argparse.ArgumentParser(description="RepoFit: read-only GitHub repository assessment")
    sub=parser.add_subparsers(dest="command",required=True)
    ev=sub.add_parser("evaluate")
    ev.add_argument("repo")
    ev.add_argument("--criteria",help="Comma-separated criteria; security always included")
    ev.add_argument("--scanner",help="Absolute path of a reviewed, locally installed Cisco skill-scanner")
    srv=sub.add_parser("serve")
    srv.add_argument("--port",type=int,default=8765)
    srv.add_argument("--scanner",help="Absolute path of a reviewed, locally installed Cisco skill-scanner")
    args=parser.parse_args()
    token=os.environ.get("GITHUB_TOKEN")
    try:
        if args.command=="evaluate":
            report=evaluate(args.repo,parse_criteria(args.criteria),token=token,scanner_path=args.scanner)
            print(json.dumps(report,indent=2,ensure_ascii=True))
        else:
            if not 1024<=args.port<=65535:
                raise RepoError("Port must be 1024..65535",400)
            with HTTPServer(("127.0.0.1",args.port),make_handler(Service(token,args.scanner))) as http:
                print(f"RepoFit API: http://127.0.0.1:{args.port}",flush=True)
                try:
                    http.serve_forever()
                except KeyboardInterrupt:
                    pass
    except RepoError as exc:
        print(json.dumps({"error":str(exc),"http_status":exc.status}))
        raise SystemExit(2)
if __name__=="__main__":
    main()
