//! Self-contained HTML timeline report writer.
//!
//! Every string in an event may come from an attacker, so log text only ever
//! reaches the page as JSON inside a data block, and the script renders it
//! with `textContent`. The Content Security Policy allows only the script and
//! style below, by hash, and no network access.

use std::io::Write;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

use crate::model::TimelineEvent;

const STYLE: &str = r#"
:root { color-scheme: light; }
[hidden] { display: none !important; }
body { margin: 0 auto; padding: 1rem; max-width: 120rem; font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; background: #fff; color: #1b1b1b; }
h1 { font-size: 1.3rem; margin: 0 0 .75rem; }
h3 { font-size: .95rem; margin: .75rem 0 .25rem; }
p { margin: .25rem 0; }
dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .15rem 1rem; margin: 0; }
dt { font-weight: 600; }
dd { margin: 0; }
td, dd, p, li { overflow-wrap: anywhere; unicode-bidi: isolate; }
.mono, .ts { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .92em; }
.mono { white-space: pre-wrap; }
.ts { white-space: nowrap; }
#summary { margin-bottom: 1rem; }
#flag-counts { width: auto; margin-bottom: 1rem; }
#flag-counts caption { text-align: left; font-weight: 600; padding-bottom: .25rem; }
#filters { position: sticky; top: 0; z-index: 1; display: flex; flex-wrap: wrap; align-items: center; gap: .5rem 1.5rem; padding: .5rem 0; background: #fff; border-bottom: 1px solid #c8c8c8; }
#q { width: 22rem; max-width: 100%; }
#status { color: #4a4a4a; }
.table-wrap { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; vertical-align: top; padding: .25rem .5rem; border-bottom: 1px solid #e2e2e2; }
th { background: #f2f2f2; white-space: nowrap; }
tr.row { cursor: pointer; }
tr.row:hover { background: #eef3fb; }
tr.row:focus { outline: 2px solid #2458b3; outline-offset: -2px; }
tr.row-low { background: #fffbe3; }
tr.row-medium { background: #fff0dc; }
tr.row-high { background: #fde4e4; }
tr.row-low > td:first-child { box-shadow: inset 4px 0 #c9a400; }
tr.row-medium > td:first-child { box-shadow: inset 4px 0 #d86a00; }
tr.row-high > td:first-child { box-shadow: inset 4px 0 #c62828; }
tr.detail > td { background: #fafafa; padding: .25rem 1rem 1rem; }
.flag { display: inline-block; padding: 0 .35rem; margin: 0 .25rem .15rem 0; border-radius: 3px; font-size: .85em; white-space: nowrap; }
.flag.sev-low { background: #fff1a8; color: #4d3d00; }
.flag.sev-medium { background: #a84b00; color: #fff; }
.flag.sev-high { background: #b71c1c; color: #fff; }
.flag-detail { border-left: 4px solid #999; padding: .1rem .75rem; margin: .5rem 0; }
.flag-detail.sev-low { border-color: #c9a400; }
.flag-detail.sev-medium { border-color: #d86a00; }
.flag-detail.sev-high { border-color: #c62828; }
.flag-detail ul { margin: .25rem 0; padding-left: 1.25rem; }
#more { margin: .75rem 0; }
@media (max-width: 700px) {
  body { padding: .5rem; }
  dl { grid-template-columns: minmax(0, 1fr); }
  dd { margin-bottom: .35rem; }
}
"#;

const SCRIPT: &str = r#"
'use strict';
const events = JSON.parse(document.getElementById('events').textContent);
const byId = (id) => document.getElementById(id);
const SEVERITY = new Map([['low', 1], ['medium', 2], ['high', 3]]);
const SEVERITY_NAME = ['none', 'low', 'medium', 'high'];
const PAGE_SIZE = 500;
const FIELDS = ['ts', 'host', 'source', 'channel', 'provider', 'event_id', 'record_id', 'kind',
  'user', 'src_ip', 'logon_type', 'logon_id', 'process', 'pid', 'parent_process', 'ppid',
  'command_line', 'target', 'summary', 'file'];
const MONOSPACE = new Set(['ts', 'command_line', 'process', 'parent_process', 'file', 'logon_id']);

const node = (tag, className, text) => {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined && text !== null) element.textContent = String(text);
  return element;
};
const severityOf = (name) => SEVERITY.get(name) || 0;
const severityClass = (name) => 'sev-' + SEVERITY_NAME[severityOf(name)];
const byText = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const valueText = (value) => (typeof value === 'string' ? value : JSON.stringify(value, null, 2));
const addPair = (list, label, value, mono) => {
  list.append(node('dt', '', label), node('dd', mono ? 'mono' : '', value));
};

const topSeverity = events.map((ev) => ev.flags.reduce((max, f) => Math.max(max, severityOf(f.severity)), 0));
const haystack = events.map((ev) => [ev.ts, ev.host, ev.event_id, ev.kind, ev.user, ev.summary]
  .concat(ev.flags.map((f) => f.severity + ' ' + f.rule))
  .filter((v) => v !== undefined && v !== null)
  .join('\n')
  .toLowerCase());

const renderSummary = () => {
  const list = byId('summary');
  addPair(list, 'Events', events.length);
  if (events.length === 0) return;
  let first = events[0].ts;
  let last = first;
  const hosts = new Set();
  const counts = new Map();
  events.forEach((ev) => {
    if (ev.ts < first) first = ev.ts;
    if (ev.ts > last) last = ev.ts;
    hosts.add(ev.host);
    for (const f of ev.flags) {
      if (!counts.has(f.severity)) counts.set(f.severity, new Map());
      const rules = counts.get(f.severity);
      rules.set(f.rule, (rules.get(f.rule) || 0) + 1);
    }
  });
  addPair(list, 'Flagged', topSeverity.filter((s) => s > 0).length);
  addPair(list, 'First (UTC)', first, true);
  addPair(list, 'Last (UTC)', last, true);
  const hostList = Array.from(hosts).sort(byText);
  let hostText = hostList.slice(0, 50).join(', ');
  if (hostList.length > 50) hostText += ', and ' + (hostList.length - 50) + ' more';
  addPair(list, 'Hosts (' + hostList.length + ')', hostText);

  const severities = Array.from(counts.keys())
    .sort((a, b) => severityOf(b) - severityOf(a) || byText(a, b));
  const body = byId('flag-count-rows');
  for (const severity of severities) {
    const rules = counts.get(severity);
    for (const rule of Array.from(rules.keys()).sort(byText)) {
      const tr = node('tr');
      const badge = node('td');
      badge.append(node('span', 'flag ' + severityClass(severity), severity));
      tr.append(badge, node('td', '', rules.get(rule)), node('td', '', rule));
      body.append(tr);
    }
  }
  byId('flag-counts').hidden = severities.length === 0;
};

const buildRow = (i) => {
  const ev = events[i];
  const tr = node('tr', 'row row-' + SEVERITY_NAME[topSeverity[i]]);
  tr.tabIndex = 0;
  tr.dataset.index = String(i);
  tr.setAttribute('aria-expanded', 'false');
  const flags = node('td');
  for (const f of ev.flags) {
    flags.append(node('span', 'flag ' + severityClass(f.severity), f.severity + ' ' + f.rule));
  }
  tr.append(
    node('td', 'ts', ev.ts),
    node('td', '', ev.host),
    node('td', '', ev.event_id),
    node('td', '', ev.kind),
    node('td', '', ev.user),
    node('td', '', ev.summary),
    flags,
  );
  return tr;
};

const buildDetail = (i) => {
  const ev = events[i];
  const tr = node('tr', 'detail');
  const cell = node('td');
  cell.colSpan = 7;
  const fields = node('dl');
  for (const key of FIELDS) {
    if (ev[key] !== undefined && ev[key] !== null) addPair(fields, key, valueText(ev[key]), MONOSPACE.has(key));
  }
  cell.append(node('h3', '', 'Fields'), fields);

  const details = Object.entries(ev.details || {}).sort((a, b) => byText(a[0], b[0]));
  if (details.length > 0) {
    const list = node('dl');
    for (const [key, value] of details) addPair(list, key, valueText(value), true);
    cell.append(node('h3', '', 'Details'), list);
  }

  if (ev.flags.length > 0) cell.append(node('h3', '', 'Flags'));
  for (const f of ev.flags) {
    const box = node('div', 'flag-detail ' + severityClass(f.severity));
    const title = node('p');
    title.append(node('span', 'flag ' + severityClass(f.severity), f.severity), ' ', node('strong', '', f.rule));
    box.append(title, node('p', '', f.reason));
    if (f.attack && f.attack.length > 0) box.append(node('p', '', 'ATT&CK: ' + f.attack.join(', ')));
    if (f.related && f.related.length > 0) {
      box.append(node('p', '', 'Related events:'));
      const items = node('ul');
      for (const ref of f.related) {
        const parts = [ref.ts];
        if (ref.channel !== undefined && ref.channel !== null) parts.push(ref.channel);
        if (ref.record_id !== undefined && ref.record_id !== null) parts.push('record ' + ref.record_id);
        items.append(node('li', 'mono', parts.join('  ')));
      }
      box.append(items);
    }
    cell.append(box);
  }
  tr.append(cell);
  return tr;
};

const rowCache = new Map();
const detailCache = new Map();
const expanded = new Set();
const rowFor = (i) => {
  if (!rowCache.has(i)) rowCache.set(i, buildRow(i));
  return rowCache.get(i);
};
const detailFor = (i) => {
  if (!detailCache.has(i)) detailCache.set(i, buildDetail(i));
  return detailCache.get(i);
};

const toggle = (tr) => {
  const i = Number(tr.dataset.index);
  if (expanded.has(i)) {
    expanded.delete(i);
    detailFor(i).remove();
    tr.setAttribute('aria-expanded', 'false');
  } else {
    expanded.add(i);
    tr.after(detailFor(i));
    tr.setAttribute('aria-expanded', 'true');
  }
};

const rows = byId('rows');
let matches = [];
let shown = 0;
let pending = 0;

const showMore = () => {
  const end = Math.min(matches.length, shown + PAGE_SIZE);
  const batch = document.createDocumentFragment();
  for (; shown < end; shown += 1) {
    const i = matches[shown];
    batch.append(rowFor(i));
    if (expanded.has(i)) batch.append(detailFor(i));
  }
  rows.append(batch);
  byId('more').hidden = shown >= matches.length;
  byId('no-match').hidden = matches.length > 0;
  byId('status').textContent = 'Showing ' + shown + ' of ' + matches.length + ' matching events (' + events.length + ' total)';
};

const applyFilters = () => {
  const query = byId('q').value.toLowerCase();
  const flaggedOnly = byId('flagged').checked;
  const minimum = Number(byId('min-severity').value) || 0;
  matches = [];
  for (let i = 0; i < events.length; i += 1) {
    if (flaggedOnly && topSeverity[i] === 0) continue;
    if (topSeverity[i] < minimum) continue;
    if (query && !haystack[i].includes(query)) continue;
    matches.push(i);
  }
  shown = 0;
  rows.replaceChildren();
  showMore();
};

rows.addEventListener('click', (e) => {
  const tr = e.target.closest('tr.row');
  if (!tr || String(window.getSelection()) !== '') return;
  toggle(tr);
});
rows.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const tr = e.target.closest('tr.row');
  if (!tr) return;
  e.preventDefault();
  toggle(tr);
});
byId('q').addEventListener('input', () => {
  clearTimeout(pending);
  pending = setTimeout(applyFilters, 150);
});
byId('flagged').addEventListener('change', applyFilters);
byId('min-severity').addEventListener('change', applyFilters);
byId('more').addEventListener('click', showMore);

renderSummary();
if (events.length === 0) {
  byId('timeline').hidden = true;
} else {
  applyFilters();
}
"#;

const BODY: &str = r#"<h1>evtx-triage timeline</h1>
<noscript><p>This report needs JavaScript to show the events. The same data is in the JSONL output (--format jsonl).</p></noscript>
<dl id="summary"></dl>
<table id="flag-counts" hidden>
<caption>Flags by severity and rule</caption>
<thead><tr><th>Severity</th><th>Count</th><th>Rule</th></tr></thead>
<tbody id="flag-count-rows"></tbody>
</table>
<section id="timeline">
<div id="filters">
<label>Search <input type="search" id="q" autocomplete="off" spellcheck="false"></label>
<label><input type="checkbox" id="flagged"> Flagged only</label>
<label>Minimum severity <select id="min-severity">
<option value="0">any</option>
<option value="1">low</option>
<option value="2">medium</option>
<option value="3">high</option>
</select></label>
<span id="status" aria-live="polite"></span>
</div>
<div class="table-wrap">
<table>
<thead><tr><th>Time (UTC)</th><th>Host</th><th>Event ID</th><th>Kind</th><th>User</th><th>Summary</th><th>Flags</th></tr></thead>
<tbody id="rows"></tbody>
</table>
</div>
<p id="no-match" hidden>No events match the filters.</p>
<button type="button" id="more" hidden>Show more</button>
</section>
"#;

pub fn write(out: &mut dyn Write, events: &[TimelineEvent]) -> anyhow::Result<()> {
    let count = match events.len() {
        1 => "1 event".to_string(),
        n => format!("{n} events"),
    };
    write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">\n\
         <title>evtx-triage timeline: {count}</title>\n\
         <style>{STYLE}</style>\n</head>\n<body>\n{BODY}",
        csp = content_security_policy(),
    )?;
    if events.is_empty() {
        out.write_all(b"<p class=\"empty\">There are no events in this timeline.</p>\n")?;
    }
    out.write_all(b"<script type=\"application/json\" id=\"events\">")?;
    write_events_json(out, events)?;
    write!(
        out,
        "</script>\n<script>{SCRIPT}</script>\n</body>\n</html>\n"
    )?;
    Ok(())
}

fn content_security_policy() -> String {
    format!(
        "default-src 'none'; script-src '{}'; style-src '{}'; img-src data:; \
         base-uri 'none'; form-action 'none'",
        csp_hash(SCRIPT),
        csp_hash(STYLE)
    )
}

fn csp_hash(source: &str) -> String {
    format!(
        "sha256-{}",
        STANDARD.encode(Sha256::digest(source.as_bytes()))
    )
}

fn write_events_json(out: &mut dyn Write, events: &[TimelineEvent]) -> anyhow::Result<()> {
    out.write_all(b"[")?;
    let mut escaped = String::new();
    for (i, event) in events.iter().enumerate() {
        if i > 0 {
            out.write_all(b",\n")?;
        }
        escaped.clear();
        escape_for_script(&serde_json::to_string(event)?, &mut escaped);
        out.write_all(escaped.as_bytes())?;
    }
    out.write_all(b"]")?;
    Ok(())
}

// These characters only occur inside JSON strings, where the `\uXXXX` form is
// equivalent. Without `<` no `</script` or `<!--` can end or alter the data
// block; U+2028 and U+2029 are line terminators to older JavaScript parsers.
fn escape_for_script(json: &str, out: &mut String) {
    for c in json.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use serde_json::{Value, json};

    use crate::model::{EventKind, EventRef, Flag, Severity, SourceKind, TimelineEvent};

    use super::*;

    const DATA_OPEN: &str = "<script type=\"application/json\" id=\"events\">";

    const PAYLOADS: [&str; 8] = [
        "</script><script>alert(1)</script>",
        "<!--",
        "\"><img src=x onerror=alert(1)>",
        "&lt;",
        "line\u{2028}separator",
        "paragraph\u{2029}separator",
        "nul\u{0}byte",
        "escape\u{1b}[31mred",
    ];

    fn render(events: &[TimelineEvent]) -> String {
        let mut buf = Vec::new();
        write(&mut buf, events).unwrap();
        String::from_utf8(buf).unwrap()
    }

    /// Splits the output into (before data block, data block content, after).
    fn split_data(html: &str) -> (&str, &str, &str) {
        let start = html.find(DATA_OPEN).expect("data block opening tag") + DATA_OPEN.len();
        let len = html[start..]
            .to_ascii_lowercase()
            .find("</script")
            .expect("data block closing tag");
        (
            &html[..start],
            &html[start..start + len],
            &html[start + len..],
        )
    }

    fn between<'a>(html: &'a str, open: &str, close: &str) -> &'a str {
        let start = html.find(open).expect("opening tag") + open.len();
        let len = html[start..].find(close).expect("closing tag");
        &html[start..start + len]
    }

    fn hostile_events() -> Vec<TimelineEvent> {
        let ts = Timestamp::from_second(1_700_000_000).unwrap();
        PAYLOADS
            .iter()
            .enumerate()
            .map(|(i, payload)| {
                let mut e = TimelineEvent::new(
                    ts,
                    *payload,
                    SourceKind::Evtx,
                    EventKind::ProcessCreate,
                    *payload,
                );
                e.channel = Some((*payload).into());
                e.event_id = Some(4688);
                e.record_id = Some(i as u64);
                e.user = Some((*payload).into());
                e.command_line = Some((*payload).into());
                e.summary = (*payload).into();
                e.details.insert((*payload).into(), json!(payload));
                e.details
                    .insert("nested".into(), json!({ "value": [payload] }));
                e.flags.push(Flag {
                    rule: payload.to_string().into(),
                    severity: Severity::High,
                    reason: (*payload).into(),
                    related: vec![EventRef {
                        ts,
                        channel: Some((*payload).into()),
                        record_id: Some(1),
                    }],
                    attack: vec![payload.to_string().into()],
                });
                e
            })
            .collect()
    }

    fn sample_events() -> Vec<TimelineEvent> {
        let mut e1 = TimelineEvent::new(
            Timestamp::from_second(1_700_000_000).unwrap(),
            "WS01",
            SourceKind::Evtx,
            EventKind::ProcessCreate,
            "Security.evtx",
        );
        e1.event_id = Some(4688);
        e1.command_line = Some("powershell -enc SQBFAFgA".into());
        e1.summary = "process created".into();
        e1.flags.push(Flag {
            rule: "encoded_powershell".into(),
            severity: Severity::Medium,
            reason: "encoded command".into(),
            related: vec![],
            attack: vec!["T1059.001".into()],
        });
        let e2 = TimelineEvent::new(
            Timestamp::from_second(1_700_000_060).unwrap(),
            "web01",
            SourceKind::Journald,
            EventKind::LogonSuccess,
            "journal.json",
        );
        vec![e1, e2]
    }

    #[test]
    fn hostile_text_stays_inside_the_data_block() {
        let events = hostile_events();
        let html = render(&events);
        let (_, data, after) = split_data(&html);

        assert!(!data.to_ascii_lowercase().contains("</script"));
        assert!(!data.contains("<!--"));
        assert!(!html.contains("<img"));
        assert!(
            after.starts_with("</script>\n<script>"),
            "the data block must end where the writer ends it"
        );

        let parsed: Value = serde_json::from_str(data).unwrap();
        assert_eq!(parsed, serde_json::to_value(&events).unwrap());
        for (value, payload) in parsed.as_array().unwrap().iter().zip(PAYLOADS) {
            assert_eq!(value["host"], payload);
            assert_eq!(value["user"], payload);
            assert_eq!(value["command_line"], payload);
            assert_eq!(value["summary"], payload);
            assert_eq!(value["file"], payload);
            assert_eq!(value["details"][payload], payload);
            assert_eq!(value["details"]["nested"]["value"][0], payload);
            assert_eq!(value["flags"][0]["rule"], payload);
            assert_eq!(value["flags"][0]["reason"], payload);
            assert_eq!(value["flags"][0]["attack"][0], payload);
            assert_eq!(value["flags"][0]["related"][0]["channel"], payload);
        }
    }

    #[test]
    fn data_block_holds_the_jsonl_objects() {
        let events = sample_events();
        let html = render(&events);
        let (_, data, _) = split_data(&html);
        let parsed: Vec<Value> = serde_json::from_str(data).unwrap();

        let mut jsonl = Vec::new();
        crate::output::write_jsonl(&mut jsonl, &events).unwrap();
        let expected: Vec<Value> = String::from_utf8(jsonl)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(parsed, expected);
    }

    #[test]
    fn escape_for_script_rewrites_only_the_dangerous_characters() {
        let mut out = String::new();
        escape_for_script("a<b>c&d\u{2028}e\u{2029}f\\\"é", &mut out);
        assert_eq!(out, "a\\u003cb\\u003ec\\u0026d\\u2028e\\u2029f\\\"é");
    }

    #[test]
    fn csp_hashes_match_the_inline_script_and_style() {
        let html = render(&sample_events());
        let csp = between(
            &html,
            "<meta http-equiv=\"Content-Security-Policy\" content=\"",
            "\"",
        );
        assert!(csp.starts_with("default-src 'none'; "));
        assert!(csp.contains("img-src data:; base-uri 'none'; form-action 'none'"));
        let script_hash = between(csp, "script-src 'sha256-", "'");
        let style_hash = between(csp, "style-src 'sha256-", "'");

        let (_, _, after) = split_data(&html);
        let script = between(after, "<script>", "</script>");
        let style = between(&html, "<style>", "</style>");
        assert_eq!(html.matches("<script>").count(), 1);
        assert_eq!(html.matches("<style>").count(), 1);

        assert_eq!(
            script_hash,
            STANDARD.encode(Sha256::digest(script.as_bytes()))
        );
        assert_eq!(
            style_hash,
            STANDARD.encode(Sha256::digest(style.as_bytes()))
        );
    }

    fn has_inline_handler(text: &str) -> bool {
        let bytes = text.as_bytes();
        bytes.windows(3).enumerate().any(|(i, w)| {
            if !(w[0].is_ascii_whitespace() && w[1] == b'o' && w[2] == b'n') {
                return false;
            }
            let rest = &bytes[i + 3..];
            let letters = rest.iter().take_while(|b| b.is_ascii_alphabetic()).count();
            letters > 0
                && rest[letters..]
                    .iter()
                    .find(|b| !b.is_ascii_whitespace())
                    .is_some_and(|b| *b == b'=')
        })
    }

    #[test]
    fn page_uses_no_forbidden_api_or_network_url() {
        let html = render(&hostile_events());
        let (before, _, after) = split_data(&html);
        let code = format!("{before}{after}").to_ascii_lowercase();
        for forbidden in [
            "innerhtml",
            "outerhtml",
            "insertadjacenthtml",
            "document.write",
            "eval(",
            "function(",
            "function (",
            "new function",
            "javascript:",
            "http://",
            "https://",
            "fetch(",
            "xmlhttprequest",
            "url(",
            "@import",
            "<img",
            "<link",
            "<iframe",
            "src=",
        ] {
            assert!(!code.contains(forbidden), "page contains {forbidden:?}");
        }
        assert!(
            !has_inline_handler(&code),
            "page has an inline event handler"
        );
        assert!(has_inline_handler(" onclick = x"));
        assert!(!has_inline_handler(" open = x"));
    }

    #[test]
    fn empty_timeline_gives_a_page_saying_so() {
        let html = render(&[]);
        assert!(
            html.starts_with(
                "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">"
            )
        );
        assert!(html.ends_with("</body>\n</html>\n"));
        assert!(html.contains("<title>evtx-triage timeline: 0 events</title>"));
        assert!(html.contains("There are no events in this timeline."));
        let (_, data, _) = split_data(&html);
        assert_eq!(data, "[]");
    }

    #[test]
    fn title_counts_events() {
        let events = sample_events();
        assert!(render(&events[..1]).contains("<title>evtx-triage timeline: 1 event</title>"));
        let html = render(&events);
        assert!(html.contains("<title>evtx-triage timeline: 2 events</title>"));
        assert!(!html.contains("There are no events"));
    }

    #[test]
    fn output_is_deterministic() {
        let mut events = sample_events();
        events.extend(hostile_events());
        assert_eq!(render(&events), render(&events));
    }
}
