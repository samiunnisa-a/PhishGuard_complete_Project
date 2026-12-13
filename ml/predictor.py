import os, joblib
def load_model(path):
    return joblib.load(path) if os.path.exists(path) else None
def heuristic_probability(f):
    score=0.05
    score+=0.30*f["has_ip"]+0.15*f["at_symbol"]+0.12*f["many_subdomains"]
    score+=0.10*f["non_https"]+min(.20,.03*f["suspicious_words"])
    score+=min(.15,max(0,(f["url_length"]-70)/250))
    return min(.99,max(.01,score))
