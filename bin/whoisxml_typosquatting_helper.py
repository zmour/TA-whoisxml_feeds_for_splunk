"""Modular input: WhoisXML API Domain Feeds Add-on for Splunk - Typosquatting domains. Pulls records from the vendor REST API with a checkpoint, retries and the add-on proxy."""
import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone

import requests
from splunklib import modularinput as smi

import ta_common

CFG = json.loads(r"""{"path": "/v1/feeds/typosquatting", "auth": "header:X-Api-Key", "params": {"from": "{since_s}", "to": "{until_s}", "limit": 1000}, "limit": 1000, "items": "items", "paging": "cursor", "cursor_path": "next", "cursor_param": "cursor", "more_key": "hasMore", "time_fields": ["timestamp", "created_at", "createdAt", "created", "time", "event_time", "eventTime", "date", "updated_at", "updatedAt"], "overlap": 3600, "base_url": "https://feeds-api.whoisxmlapi.com"}""")
RETRY = (429, 500, 502, 503, 504)
LINKS = {}  # Link header of the last response (paging == "link")


def _ts(v):
    """Epoch seconds from ISO 8601 or epoch (s or ms); None if unreadable."""
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)) or re.fullmatch(r"\d+(\.\d+)?", str(v)):
        f = float(v)
        return f / 1e9 if f > 1e17 else f / 1e6 if f > 1e14 else f / 1000 if f > 1e12 else f  # ns, us, ms or s
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def dig(obj, path):
    for k in path.split("."):
        obj = obj.get(k) if isinstance(obj, dict) else None
    return obj


def fill(obj, ctx):
    """Replace {placeholders}; a value that is only one placeholder keeps the context type; empty values are dropped."""
    if isinstance(obj, str):
        m = re.fullmatch(r"\{(\w+)\}", obj)
        if m:
            return ctx.get(m.group(1), "")
        return re.sub(r"\{(\w+)\}", lambda m: str(ctx.get(m.group(1), "")), obj)
    if isinstance(obj, dict):
        out = {k: fill(v, ctx) for k, v in obj.items()}
        return {k: v for k, v in out.items() if v not in ("", None)}
    if isinstance(obj, list):
        return [fill(v, ctx) for v in obj]
    return obj


def items_of(body, key):
    if isinstance(body, str):  # newline-delimited JSON
        return [json.loads(l) for l in body.splitlines() if l.strip().startswith("{")]
    if isinstance(body, list):
        return body
    if not isinstance(body, dict):
        return []
    for k in ([key] if key else []) + ["data", "events", "items", "results", "logs", "trails", "queryResults"]:
        if isinstance(dig(body, k), list):
            return dig(body, k)
    return next((v for v in body.values() if isinstance(v, list)), [])


def auth_parts(acc, token=None):
    a, key = CFG["auth"], acc.get("api_key", "")
    if a in ("oauth_cc", "token_post"):
        return {"headers": {"Authorization": "Bearer " + token}}
    if a == "bearer":
        return {"headers": {"Authorization": "Bearer " + key}}
    if a == "basic":
        return {"auth": (acc.get("username") or CFG.get("basic_user", "api"), key)}
    if a.startswith("header:"):
        return {"headers": {a[7:]: CFG.get("key_prefix", "") + key}}
    return {"body": {CFG.get("body_key", "api_key"): key}}  # key sent in the JSON body (vendor requirement)


def call(session, method, url, proxies, auth, params, body, sleep, retries, timeout, verify, form=None):
    if "body" in auth:
        body = dict(body or {}, **auth["body"])
    for attempt in range(retries + 1):
        r = session.request(method, url, params=params or None, json=body, data=form, headers=auth.get("headers", {}), auth=auth.get("auth"),
                            proxies=proxies, timeout=timeout, verify=verify)
        if r.status_code in RETRY and attempt < retries:
            ra = str((getattr(r, "headers", None) or {}).get("Retry-After", ""))
            sleep(min(float(ra) if ra.isdigit() else 2 ** attempt, 60))
            continue
        if r.status_code >= 400:
            raise RuntimeError("HTTP %d from %s" % (r.status_code, url.split("?")[0]))
        LINKS.clear()
        LINKS.update(getattr(r, "links", None) or {})
        try:
            return r.json()
        except ValueError:
            return r.text


def collect(acc, inp, proxies, state, session=requests, sleep=time.sleep, now=None, retries=3, timeout=60):
    """Yield (epoch, record) newer than the checkpoint; update state['last'] and state['ids'] when exhausted."""
    now = now or time.time()
    first = now - 86400 * int(inp.get("start_days") or 1)
    since = max(float(state.get("last", first)) - CFG.get("overlap", 300), now - 86400 * 30)
    seen, ids, newest = set(state.get("ids", [])), [], float(state.get("last", 0))
    ctx = dict(inp, since=iso(since), until=iso(now), since_date=iso(since)[:10], until_date=iso(now)[:10],
               since_s=int(since), until_s=int(now), since_ms=int(since * 1000), until_ms=int(now * 1000),
               since_msz=iso(since)[:-1] + ".000Z", until_msz=iso(now)[:-1] + ".000Z",
               since_sp=iso(since)[:19].replace("T", " "), until_sp=iso(now)[:19].replace("T", " "),
               since_dmy=datetime.fromtimestamp(since, timezone.utc).strftime("%d/%m/%Y"),
               days=int((now - since) // 86400), limit=CFG.get("limit", 100))
    base = (acc.get("base_url") or CFG["base_url"]).strip().rstrip("/")
    verify = str(acc.get("verify_ssl", "1")).lower() in ("1", "true")
    token = None
    if CFG["auth"] == "oauth_cc":  # client credentials: client ID in username, client secret in api_key
        cid, sec = acc.get("username", ""), acc.get("api_key", "")
        form = {"grant_type": "client_credentials", **({"scope": CFG["scope"]} if CFG.get("scope") else {}),
                **({"client_id": cid, "client_secret": sec} if CFG.get("cc_in_body") else {})}
        tok = call(session, "POST", fill(CFG["token_url"], {"base": base}), proxies, {} if CFG.get("cc_in_body") else {"auth": (cid, sec)}, None, None,
                   sleep, retries, timeout, verify, form=form)
        token = tok.get("access_token", "") if isinstance(tok, dict) else ""
    if CFG["auth"] == "token_post":  # vendor login endpoint: JSON body with the client ID and secret, token in the JSON answer
        creds = dict(ctx, client_id=acc.get("username", ""), client_secret=acc.get("api_key", ""))
        tok = call(session, "POST", base + CFG["token_path"], proxies, {}, None, fill(CFG["token_body"], creds), sleep, retries, timeout, verify)
        token = str(dig(tok, CFG.get("token_json", "access_token")) or "") if isinstance(tok, dict) else ""
    if CFG["auth"] in ("oauth_cc", "token_post"):
        if not token:
            raise RuntimeError("no access_token returned by the token endpoint")
    auth, method = auth_parts(acc, token), CFG.get("method", "GET")
    auth = dict(auth, headers=dict(auth.get("headers", {}), **fill(CFG.get("headers", {}), ctx)))
    page, offset, cursor, next_url = CFG.get("page_start", 1), 0, None, None
    if CFG.get("persist"):  # vendor keeps a server-side position (cursor/offset): resume from it
        cursor, offset = state.get("cursor") or None, int(state.get("offset", 0))
    drop = set(CFG.get("redact", [])) if str(inp.get("redact_content", "1")).lower() in ("1", "true") else set()
    for _ in range(CFG.get("max_pages", 200)):
        ctx.update(page=page, offset=offset)
        params, body = fill(CFG.get("params", {}), ctx), (fill(CFG.get("body", {}), ctx) if method == "POST" else None)
        if cursor:
            if CFG.get("cursor_only"):  # vendor rejects filters on follow-up pages
                params, body = ({}, None) if method == "GET" else (params, {})
            (params if method == "GET" else body)[CFG["cursor_param"]] = cursor
        url = next_url or base + fill(CFG["path"], ctx)
        resp = call(session, method, url, proxies, auth, None if next_url else params, body, sleep, retries, timeout, verify)
        rows, older = items_of(resp, CFG.get("items")), False
        raw_rows = rows
        if CFG.get("unwrap"):  # list of {cursor, <object>} wrappers
            rows = [r.get(CFG["unwrap"]) for r in rows if isinstance(r, dict)]
        for r in rows:
            if not isinstance(r, dict):
                continue
            t = next((_ts(dig(r, f)) for f in CFG.get("time_fields", []) if _ts(dig(r, f))), None) or now
            if t < since:
                older = True
                continue
            rid = next((str(dig(r, f)) for f in CFG.get("id_fields", ["id"]) if dig(r, f)), "") \
                or hashlib.sha256(json.dumps(r, sort_keys=True).encode()).hexdigest()
            if rid in seen:
                continue
            seen.add(rid)
            ids.append(rid)
            newest = max(newest, t)
            yield t, {k: v for k, v in r.items() if k not in drop}
        paging, full = CFG.get("paging", "none"), len(rows) >= CFG.get("limit", 100)
        more = dig(resp, CFG["more_key"]) if CFG.get("more_key") and isinstance(resp, dict) else None
        if CFG.get("desc") and older:
            break
        if CFG.get("more_key") and paging != "page" and not more:
            break
        if paging == "page" and rows and (more if CFG.get("more_key") else full):
            page += 1
            continue
        if paging == "offset" and full:
            offset += len(rows)
            continue
        if paging == "cursor" and isinstance(resp, dict) and dig(resp, CFG["cursor_path"]):
            new = dig(resp, CFG["cursor_path"])
            if rows and new != cursor:
                cursor = new
                continue
            if CFG.get("persist"):
                cursor = new  # keep the newest server position even on an empty page
        if paging == "row_cursor" and full and isinstance(raw_rows[-1], dict) and raw_rows[-1].get(CFG["row_cursor"]):
            cursor = raw_rows[-1][CFG["row_cursor"]]
            continue
        if paging == "next_url" and rows and isinstance(resp, dict) and dig(resp, CFG["next_path"]):
            nxt = dig(resp, CFG["next_path"])
            next_url = nxt if nxt.startswith("http") else base + nxt
            continue
        if paging == "link" and rows and (LINKS.get("next") or {}).get("url"):
            next_url = LINKS["next"]["url"]
            continue
        break
    if CFG.get("persist"):
        state["cursor"], state["offset"] = cursor, offset
    state["last"] = newest or since + CFG.get("overlap", 300)
    state["ids"] = (list(state.get("ids", [])) + ids)[-5000:]


def validate_input(definition):
    return


def stream_events(inputs, ew):
    sk = inputs.metadata["session_key"]
    for name, item in inputs.inputs.items():
        logger = ta_common.logger_for(sk, "whoisxml_typosquatting")
        ckpt = os.path.join(inputs.metadata["checkpoint_dir"], re.sub(r"[^\w.-]", "_", name) + ".json")
        try:
            state = json.load(open(ckpt)) if os.path.exists(ckpt) else {}
            acc = ta_common.get_account(sk, item["account"])
            settings = ta_common.get_settings(sk)
            extra = settings.get("additional_parameters") or {}
            n = 0
            for t, rec in collect(acc, item, ta_common.proxies_from(settings), state,
                                  retries=int(extra.get("max_retries") or 3), timeout=int(extra.get("timeout") or 60)):
                ew.write_event(smi.Event(data=json.dumps(rec, default=str), time="%.3f" % t, index=item.get("index", "default"),
                                         sourcetype="whoisxml:typosquatting", source=name))
                n += 1
            with open(ckpt + ".tmp", "w") as f:
                json.dump(state, f)
            os.replace(ckpt + ".tmp", ckpt)  # checkpoint written only after every event was sent
            logger.info("input=%s account=%s events=%d", name, item["account"], n)
        except Exception as e:  # the API key is never logged
            logger.error("input=%s account=%s error=%s: %s", name, item.get("account"), type(e).__name__, str(e)[:300])
