#!/usr/bin/env python3
"""
Streamlit dashboard for security scanner results.
Reads results.json, shows an interactive tree-graph (hosts, IPs, redirects)
and a searchable table of tech stack and HTML titles.
"""

import json
import os
from pathlib import Path

import streamlit as st
from streamlit_agraph import agraph, Node, Edge, Config

# Default path to results (override with RESULTS_FILE env or file upload)
DEFAULT_RESULTS_PATH = os.environ.get("RESULTS_FILE", "results.json")


def load_results(path: str) -> list[dict]:
    """Load and return the list of host results from results.json."""
    with open(path) as f:
        data = json.load(f)
    return data if isinstance(data, list) else [data]


def build_graph(results: list[dict]) -> tuple[list[Node], list[Edge]]:
    """
    Build agraph nodes and edges: Host -> IP, Host -> Redirect destination.
    Node IDs must be unique; we use prefixes to avoid collisions.
    """
    nodes: list[Node] = []
    edges: list[Edge] = []
    seen_nodes = set()

    def add_node(nid: str, label: str, node_type: str = "host") -> None:
        if nid in seen_nodes:
            return
        seen_nodes.add(nid)
        color = "#4CAF50" if node_type == "host" else "#2196F3" if node_type == "ip" else "#FF9800"
        nodes.append(Node(id=nid, label=label[:50], size=20, color=color))

    for r in results:
        host = r.get("host") or ""
        if not host:
            continue
        host_id = f"host_{host}"
        add_node(host_id, host, "host")
        for ip in r.get("ips") or []:
            if not ip:
                continue
            ip_id = f"ip_{ip}"
            add_node(ip_id, ip, "ip")
            edges.append(Edge(source=host_id, target=ip_id, label="IP"))
        dest = r.get("redirect_destination") or ""
        if dest and dest != host:
            dest_id = f"redirect_{dest}"
            add_node(dest_id, dest[:50], "redirect")
            edges.append(Edge(source=host_id, target=dest_id, label="Redirect"))
    return nodes, edges


def main() -> None:
    st.set_page_config(page_title="Security Scanner Dashboard", layout="wide")
    st.title("Security Scanner Dashboard")

    # Input: file path or upload
    results_path = DEFAULT_RESULTS_PATH
    col1, col2 = st.columns([2, 1])
    with col1:
        path_input = st.text_input("Results file path", value=results_path, key="path")
    with col2:
        uploaded = st.file_uploader("Or upload results.json", type=["json"], key="upload")
    if uploaded:
        path_input = None
        data = json.load(uploaded)
        results = data if isinstance(data, list) else [data]
    else:
        if not path_input or not Path(path_input).exists():
            st.warning("Enter a valid results file path or upload results.json.")
            st.stop()
        results = load_results(path_input)

    if not results:
        st.info("No results to display.")
        st.stop()

    # Tabs: Graph and Table
    tab1, tab2 = st.tabs(["Host / IP / Redirect Graph", "Tech Stack & Titles"])

    with tab1:
        nodes, edges = build_graph(results)
        if not nodes:
            st.info("No nodes to display.")
        else:
            config = Config(
                width=800,
                height=600,
                directed=True,
                physics=True,
                hierarchical=False,
            )
            agraph(nodes=nodes, edges=edges, config=config)

    with tab2:
        # Build rows for table: host, title, tech (searchable)
        search = st.text_input("Search hosts, titles, or tech", key="search").lower()
        rows = []
        for r in results:
            host = r.get("host", "")
            title = r.get("html_title", "")
            tech = r.get("tech_stack") or []
            tech_str = ", ".join(tech) if isinstance(tech, list) else str(tech)
            if search and search not in (host + title + tech_str).lower():
                continue
            rows.append({"Host": host, "HTML Title": title, "Tech Stack": tech_str})
        if rows:
            st.dataframe(rows, use_container_width=True, hide_index=True)
        else:
            st.info("No rows match the search.")


if __name__ == "__main__":
    main()
