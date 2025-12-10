#!/usr/bin/env python3
import json, re, sys, datetime

PAT_EMAIL = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}')
PAT_PHONE = re.compile(r'(?:(?:\+?\d{1,3}[\s.-]?)?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4})')
KEYS = {"api_key", "apikey", "access_token", "token", "secret", "x-api-key"}


def redact_text(txt, report):
    if not isinstance(txt, str): return txt
    new = txt
    # redact emails
    for m in PAT_EMAIL.findall(txt):
        report["email"].append(m)
        new = new.replace(m, "<REDACTED_EMAIL>")
    # redact phones (8+ digits)
    for m in PAT_PHONE.findall(txt):
        if sum(c.isdigit() for c in m) >= 8:
            report["phone"].append(m)
            new = new.replace(m, "<REDACTED_PHONE>")
    # redact key patterns like api_key=VALUE or "api_key":"VALUE"
    for k in KEYS:
        pattern = re.compile(rf'({k}\s*[=:]\s*[\"\']?)([^\"\'\s,&\}}]+)', flags=re.I)
        def repl(m):
            report["api_key"].append(m.group(2))
            return m.group(1) + "<REDACTED>"
        new = pattern.sub(repl, new)
    return new

def main():
    if len(sys.argv) < 2:
        print("Usage: har_sanitizer.py file.har [outprefix]")
        sys.exit(1)

    infile = sys.argv[1]
    outprefix = sys.argv[2] if len(sys.argv) > 2 else infile.replace('.har','')

    with open(infile, encoding='utf-8') as f:
        data = json.load(f)

    report = {"api_key": [], "email": [], "phone": []}

    for e in data.get("log", {}).get("entries", []):
        req = e.get("request", {})
        # sanitize request.url
        if "url" in req:
            req["url"] = redact_text(req["url"], report)
        # sanitize headers
        for h in req.get("headers", []):
            if h.get("name","").lower() in KEYS:
                report["api_key"].append(h.get("value",""))
                h["value"] = "<REDACTED>"
            else:
                h["value"] = redact_text(h.get("value",""), report)
        # sanitize query string
        for q in req.get("queryString", []):
            if any(s in q.get("name","").lower() for s in KEYS):
                q["value"] = "<REDACTED>"
            else:
                q["value"] = redact_text(q.get("value",""), report)
        # sanitize postData.text
        post = req.get("postData", {})
        if isinstance(post, dict) and 'text' in post:
            post["text"] = redact_text(post.get("text",""), report)

    # sanitize pages[].title
    for p in data.get("log", {}).get("pages", []):
        if "title" in p:
            p["title"] = redact_text(p["title"], report)
        

    # Write sanitized HAR
    out_har = f"{outprefix}_sanitized.json"
    with open(out_har, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

    # Write markdown report
    out_md = f"{outprefix}_redaction_report.md"
    with open(out_md, 'w', encoding='utf-8') as f:
        f.write('# Redaction Report\n')
        f.write(f'Generated: {datetime.datetime.now().isoformat()}\n\n')
        f.write('| key | count | examples |\n| --- | ----: | -------- |\n')
        for k,v in report.items():
            examples = ', '.join(v[:2]).replace('\\n',' ') if v else ''
            f.write(f'| {k} | {len(v)} | {examples} |\n')

    print('Sanitized HAR written to:', out_har)
    print('Redaction report written to:', out_md)

if __name__ == "__main__":
    main()
