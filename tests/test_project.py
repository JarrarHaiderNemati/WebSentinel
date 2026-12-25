import io, json, os, sys, tempfile, threading, unittest
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.error import HTTPError
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import server

class GatewayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        server.DB=Path(cls.temp.name)/"test.sqlite3"
        server.init()
        try:
            cls.http=server.ThreadingHTTPServer(("127.0.0.1",0),server.Handler)
        except PermissionError:
            cls.http=None
            print("Socket binding unavailable; exercising actual HTTP handlers in memory.")
        if cls.http:
            cls.base="http://127.0.0.1:"+str(cls.http.server_port)
            cls.worker=threading.Thread(target=cls.http.serve_forever,daemon=True)
            cls.worker.start()
    @classmethod
    def tearDownClass(cls):
        if cls.http:
            cls.http.shutdown(); cls.http.server_close(); cls.worker.join()
        cls.temp.cleanup()
    def api(self,path,data=None,host=None):
        if self.http is None:
            # Test same production request methods and serialization without a socket.
            class MemoryHandler(server.Handler):
                def __init__(self):
                    self.path=path
                    payload=b"" if data is None else json.dumps(data).encode()
                    self.headers={"Content-Type":"application/json","Content-Length":str(len(payload)),"Host":host or "127.0.0.1"}
                    self.rfile=io.BytesIO(payload)
                    self.wfile=io.BytesIO()
                def send_response(self,status): self.status=status
                def send_header(self,key,value): pass
                def end_headers(self): pass
            h=MemoryHandler()
            h.do_GET() if data is None else h.do_POST()
            return h.status,json.loads(h.wfile.getvalue())
        req=Request(self.base+path,data=None if data is None else json.dumps(data).encode(),
          headers={"Content-Type":"application/json",**({"Host":host} if host else {})})
        try: res=urlopen(req,timeout=5)
        except HTTPError as e: res=e
        with res: return res.status,json.loads(res.read())
    def setUp(self):
        self.api("/api/policy",{"threshold":.5,"mode":"enforce"})
        self.api("/api/clear",{})
    def test_normal_allowed(self):
        status,r=self.api("/protected/search?q=laptop")
        self.assertEqual(status,200)
        self.assertEqual(r["decision"],"ALLOWED")
        self.assertIn("data",r)
    def test_suspicious_blocked(self):
        for path in ["/protected/item?id=1%20UNION%20SELECT%20name%20FROM%20users",
                     "/protected/comment?msg=%3Cscript%3Ealert(1)%3C/script%3E",
                     "/protected/files?name=../../sample.txt"]:
            status,r=self.api(path)
            self.assertEqual(status,403)
            self.assertEqual(r["decision"],"BLOCKED")
            self.assertNotIn("data",r)
    def test_post_blocked(self):
        status,r=self.api("/protected/feedback",{"comment":"<svg onload=alert(1)>"})
        self.assertEqual(status,403)
    def test_monitor(self):
        self.api("/api/policy",{"threshold":.5,"mode":"monitor"})
        status,r=self.api("/protected/files?name=../../sample.txt")
        self.assertEqual(status,200)
        self.assertEqual(r["decision"],"MONITORED")
    def test_policy_validation(self):
        self.assertEqual(self.api("/api/policy",{"threshold":2,"mode":"enforce"})[0],400)
    def test_phishing_scan(self):
        status,r=self.api("/api/scan",{"target":"http://bank-secure.example/verify-account"})
        self.assertEqual(status,200)
        self.assertEqual(r["decision"],"BLOCKED")
    def test_history(self):
        self.api("/protected")
        self.api("/protected/files?name=../../sample.txt")
        _,r=self.api("/api/dashboard")
        self.assertEqual(r["counts"],{"ALLOWED":1,"BLOCKED":1,"MONITORED":0})
        self.assertEqual(len(r["events"]),2)
    def test_model_holdout(self):
        m=server.MODEL.metrics()
        self.assertEqual(m["test_size"],400)
        self.assertGreaterEqual(m["accuracy"],.95)
        self.assertEqual(m["challenge"]["size"],40)
        self.assertGreaterEqual(m["challenge"]["accuracy"],.9)
    def test_previously_missed_attacks_blocked(self):
        for t in ["/protected/login?u=admin'--","/protected/item?id=1/**/UNION/**/SELECT/**/pw/**/FROM/**/users",
                  "/protected/item?id=1%20AND%20SLEEP(5)","/protected/q?x=<body%20onload=alert(1)>",
                  "/protected/f?p=/etc/shadow","/protected/c?h=x;%20sleep%205","/protected/c?h=`whoami`"]:
            status,r=self.api(t)
            self.assertEqual(status,403,t)
    def test_benign_technical_text_allowed(self):
        for t in ["/protected/blog?t=drop+table+tennis+tips","/protected/search?q=select+fruit+from+market",
                  "/protected/search?q=paypal-login+help","/protected/search?q=union+square+hotels"]:
            status,r=self.api(t)
            self.assertEqual(status,200,t)
    def test_explanations_include_learned_patterns(self):
        r=server.MODEL.analyze("/item?id=5' OR 1=1 -- ")
        names=[s["signal"] for s in r["signals"]]
        self.assertIn("sql_comment",names)
        self.assertTrue(any(n.startswith("pattern ") for n in names))
    def test_foreign_host_rejected(self):
        status,r=self.api("/api/dashboard",host="evil.example:8765")
        self.assertEqual(status,421)
        status,r=self.api("/api/policy",{"threshold":.9,"mode":"monitor"},host="evil.example")
        self.assertEqual(status,421)
        self.assertEqual(server.policy()["mode"],"enforce")
    def test_rule_baseline_available(self):
        from classifier import rule_flag
        self.assertTrue(rule_flag("/q?x=<script>alert(1)</script>"))
        self.assertFalse(rule_flag("/search?q=shoes"))

    def test_demo_injection_works_without_gateway(self):
        status,r=self.api("/direct/search?q=%27%20UNION%20SELECT%20username%2C%20password%20FROM%20users--")
        self.assertEqual(status,200)
        self.assertIn(["admin","Adm1n!2026"],r["data"]["rows"])
    def test_demo_injection_blocked_by_gateway(self):
        status,r=self.api("/protected/search?q=%27%20UNION%20SELECT%20username%2C%20password%20FROM%20users--")
        self.assertEqual(status,403)
        self.assertNotIn("data",r)
    def test_demo_normal_search_through_gateway(self):
        status,r=self.api("/protected/search?q=key")
        self.assertEqual(status,200)
        self.assertEqual(r["data"]["rows"],[["Keyboard",24.99]])
    def test_demo_cannot_run_stacked_queries(self):
        import vulnerable_app
        r=vulnerable_app.search("'; DROP TABLE users--")
        self.assertIn("one statement",r["error"])
        self.assertEqual(len(vulnerable_app.search("' UNION SELECT username, password FROM users--")["rows"]),10)

if __name__=="__main__": unittest.main()
