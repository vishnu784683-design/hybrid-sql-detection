import html
import re
from typing import List


SQL_KEYWORDS = {
    "select", "union", "from", "where", "and", "or", "insert", "update", "delete",
    "drop", "table", "create", "alter", "join", "like", "null", "is", "as", "into",
    "order", "by", "group", "having", "sleep", "waitfor", "benchmark", "information_schema",
    "--", "#", "/*", "*/", "'", '"', "=", "<", ">", "(", ")", ";"
}


def normalize_sql_text(text: str) -> str:
    if text is None:
        return ""
    text = str(text)
    text = html.unescape(text)
    text = text.replace("\r", " ").replace("\n", " ")
    text = re.sub(r"\s+", " ", text).strip()
    text = text.lower()
    return text


def tokenize_sql_text(text: str) -> List[str]:
    normalized = normalize_sql_text(text)
    if not normalized:
        return []
    tokens = re.findall(r"[a-zA-Z_]+|\d+|--|#|/\*|\*/|[=<>;()'\"-]+|\S", normalized)
    return [tok for tok in tokens if tok.strip()]
