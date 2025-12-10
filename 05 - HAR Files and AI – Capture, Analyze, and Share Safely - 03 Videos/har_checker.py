#!/usr/bin/env python3
import json, re, sys, datetime

# -------- Parity-with-sanitizer checker --------
# This checker mirrors the sanitizer's scanning logic exactly:
# - Same fields: request.url, request.headers[].value, request.queryString[].value (only when name NOT in KEYS substring), request.postData.text, pages[].title
# - Same patterns: emails, phones, and key=value for the KEYS set
# - Counts every occurrence (no dedupe), no response scanning, no base64 decoding
# ------------------------------------------------

PAT_EMAIL = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}')
PAT_PHONE = re.compile(r'(?:(?:\+?\d{1,3}[\s.-]?)?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4})')
KEYS = {"api_key", "apikey", "access_token", "token", "secret"}

def _audit_text(txt, report):
    """Replicates sanitizer's redact_text counting behavior without modifying text."""
    if not isinstance(txt, str):
        return

    # 1) emails: count each occurrence
    for m in PAT_EMAIL.findall(txt):
        report["email"].append(m)

    # 2) phones: count each occurrence with >= 8 digits
    for m in PAT_PHONE.findall(txt):
        if sum(c.isdigit() for c in m) >= 8:
            report["phone"].append(m)

    # 3) key=value pairs for each key in KEYS, same tokenization as sanitizer
    #    pattern: (key [:|=] ["|']? ) (value without quotes, spaces, comma, ampersand, } or })
    for k in KEYS:
        pattern = re.compile(rf'({k}\s*[=:]\s*[\"\']?)([^\"\'\s,&\}}]+)', flags=re.I)
        for m in pattern.finditer(txt):
            # group(2) is the value the sanitizer would redact and count
            report["api_key"].append(m.group(2))

def main():
    if len(sys.argv) < 2:
        print("Usage: har_checker_parity.py file.har [outprefix]")
        sys.exit(1)

    infile = sys.argv[1]
    outprefix = sys.argv[2] if len(sys.argv) > 2 else infile.rsplit(".", 1)[0]

    with open(infile, encoding='utf-8') as f:
        data = json.load(f)

    # Same buckets and counting behavior as sanitizer
    report = {"api_key": [], "email": [], "phone": []}

    log = data.get("log", {})

    # pages[].title
    for p in log.get("pages", []) or []:
        t = p.get("title")
        if t:
            _audit_text(t, report)

    # entries
    for e in log.get("entries", []) or []:
        req = e.get("request", {}) or {}

        # request.url
        if "url" in req:
            _audit_text(req["url"], report)

        # request.headers[].value
        for h in req.get("headers", []) or []:
            _audit_text(h.get("value", ""), report)

        # queryString: only audit value when the NAME does NOT include any key substring
        for q in req.get("queryString", []) or []:
            name_l = (q.get("name", "") or "").lower()
            val = q.get("value", "") or ""
            if any(s in name_l for s in KEYS):
                # Parity with sanitizer: it redacts but does NOT push into report here
                # because it does not call redact_text on this value when name matches.
                pass
            else:
                _audit_text(val, report)

        # postData.text
        post = req.get("postData", {}) or {}
        if isinstance(post, dict) and "text" in post:
            _audit_text(post.get("text", ""), report)

    # Output in the same table format style used by sanitizer's report
    print('# Redaction Report (parity checker)')
    print(f'Generated: {datetime.datetime.now().isoformat()}\n')
    print('| key | count | examples |')
    print('| --- | ----: | -------- |')
    for k, v in report.items():
        # show up to 2 examples, do NOT truncate before counting
        examples = ', '.join(v[:2]).replace('\n', ' ') if v else ''
        print(f'| {k} | {len(v)} | {examples} |')

    # Also write a markdown report, like the sanitizer
    out_md = f"{outprefix}_parity_check_report.md"
    with open(out_md, 'w', encoding='utf-8') as f:
        f.write('# Redaction Report (parity checker)\n')
        f.write(f'Generated: {datetime.datetime.now().isoformat()}\n\n')
        f.write('| key | count | examples |\n| --- | ----: | -------- |\n')
        for k, v in report.items():
            examples = ', '.join(v[:4]).replace('\n', ' ') if v else ''
            f.write(f'| {k} | {len(v)} | {examples} |\n')

    # Exit code compatible with CI
    total_hits = sum(len(v) for v in report.values())
    if total_hits > 0:
        print(f"\nFound {total_hits} items. Report saved to: {out_md}")
        sys.exit(2)
    else:
        print(f"\nNo items found. Report saved to: {out_md}")
        sys.exit(0)

if __name__ == "__main__":
    main()
