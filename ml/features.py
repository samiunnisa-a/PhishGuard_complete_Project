from urllib.parse import urlparse
import re, ipaddress

SUSPICIOUS=["login","verify","secure","account","update","signin","password","confirm","bank","wallet","bonus","free"]
FEATURE_NAMES=["url_length","host_length","dots","hyphens","digits","has_ip","at_symbol","non_https","many_subdomains","suspicious_words"]

def extract_features(url):
    raw=url.strip()
    parsed=urlparse(raw if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://",raw) else "http://"+raw)
    host=parsed.netloc.split("@")[-1].split(":")[0].lower()
    try: ipaddress.ip_address(host); has_ip=1
    except ValueError: has_ip=0
    target=(host+" "+parsed.path+"?"+parsed.query).lower()
    return {
      "url_length":len(raw),"host_length":len(host),"dots":host.count("."),
      "hyphens":host.count("-"),"digits":sum(x.isdigit() for x in host),
      "has_ip":has_ip,"at_symbol":int("@" in raw),"non_https":int(parsed.scheme!="https"),
      "many_subdomains":int(host.count(".")>=3),
      "suspicious_words":sum(w in target for w in SUSPICIOUS)
    }
