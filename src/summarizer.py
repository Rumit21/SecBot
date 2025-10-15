import re
import networkx as nx

def _sentences(text: str):
    s = re.split(r'(?<=[\.\!\?])\s+', text.strip())
    return [x.strip() for x in s if x.strip()]

def textrank_summarize(text: str, top_k: int = 3):
    sents = _sentences(text)
    if len(sents) <= top_k:
        return sents

    def words(s):  # bag of words for overlap
        return set(re.findall(r'\w+', s.lower()))

    G = nx.Graph()
    for i in range(len(sents)):
        G.add_node(i)
    for i in range(len(sents)):
        wi = words(sents[i])
        for j in range(i + 1, len(sents)):
            wj = words(sents[j])
            w = len(wi & wj)
            if w > 0:
                G.add_edge(i, j, weight=w)

    ranks = nx.pagerank(G)
    top_idx = sorted(range(len(sents)), key=lambda k: -ranks[k])[:top_k]
    top_idx.sort()
    return [sents[i] for i in top_idx]
