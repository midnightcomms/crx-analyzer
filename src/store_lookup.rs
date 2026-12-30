//! Explicit Store metadata lookup. This module never retrieves or executes a
//! CRX and never searches or uploads the local report library/profile inventory.
use regex::Regex;
use reqwest::{blocking::Client, redirect::Policy};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::Read;
use std::time::Duration;

const MAX_HTML: u64 = 8 * 1024 * 1024;
const HOST: &str = "chromewebstore.google.com";

pub fn lookup_url(query: &str) -> Result<url::Url, String> {
    let query = crate::normalize_lookup(query)?;
    let mut url = url::Url::parse("https://chromewebstore.google.com/").unwrap();
    url.path_segments_mut().unwrap().extend([if crate::valid_extension_id(&query) { "detail" } else { "search" }, &query]);
    url.query_pairs_mut().append_pair("hl", "en");
    Ok(url)
}

fn allowed(url: &url::Url) -> bool {
    url.scheme() == "https" && url.host_str() == Some(HOST) && url.port_or_known_default() == Some(443)
        && url.username().is_empty() && url.password().is_none()
}

fn text(fragment: &str) -> String {
    let tags = Regex::new(r"<[^>]*>").unwrap();
    let plain = tags.replace_all(fragment, "");
    let entities = Regex::new(r"&(#x[0-9a-fA-F]+|#[0-9]+|amp|quot|apos|lt|gt|nbsp);" ).unwrap();
    let decoded = entities.replace_all(&plain, |capture: &regex::Captures<'_>| {
        match &capture[1] {
            "amp" => "&".into(), "quot" => "\"".into(), "apos" => "'".into(), "lt" => "<".into(),
            "gt" => ">".into(), "nbsp" => " ".into(),
            value => {
                let number = if let Some(hex) = value.strip_prefix("#x") { u32::from_str_radix(hex,16).ok() }
                    else { value.strip_prefix('#').and_then(|n| n.parse::<u32>().ok()) };
                number.and_then(char::from_u32).map(|c| c.to_string()).unwrap_or_else(|| capture[0].to_string())
            }
        }
    });
    decoded.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(300).collect()
}

pub fn parse(html: &str, fetched_url: &url::Url, captured: i64) -> Result<Value,String> {
    if html.len() > MAX_HTML as usize || !allowed(fetched_url) { return Err("Invalid Store metadata response".into()); }
    let detail_id = fetched_url.path_segments().and_then(|mut parts| parts.rfind(|part| !part.is_empty()))
        .filter(|id| crate::valid_extension_id(id));
    let title = Regex::new(r"(?is)<h1\b[^>]*>(.*?)</h1\s*>").unwrap();
    let item = |id: &str,name: String| json!({"id":id,"name":name,"source_type":"chrome_web_store",
        "source":"Chrome Web Store","store_url":format!("https://{HOST}/detail/{id}"),"store_fetched_at_ms":captured});
    if fetched_url.path().starts_with("/detail/") {
        let id=detail_id.ok_or("Store listing returned an unexpected extension ID")?;
        let canonical=Regex::new(r#"(?is)<link\b[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["'][^>]*>"#).unwrap();
        let verified=canonical.captures(html).and_then(|c|url::Url::parse(&c[1]).ok()).is_some_and(|url|
            allowed(&url)&&url.path().starts_with("/detail/")&&url.path_segments().and_then(|mut parts|parts.next_back())==Some(id));
        if !verified { return Err("The Store listing identity could not be verified".into()); }
        let name=title.captures(html).map(|c| text(&c[1])).filter(|s|!s.is_empty()).ok_or("Store listing title could not be read")?;
        return Ok(json!([item(id,name)]));
    }
    let cards = Regex::new(r#"data-item-id=["']([a-p]{32})["']"#).unwrap();
    let heading = Regex::new(r"(?is)<h[23]\b[^>]*>(.*?)</h[23]\s*>").unwrap();
    let link=Regex::new(r#"href=["']((?:https://chromewebstore\.google\.com/|\./|/)detail/[^"'<>\s]+)["']"#).unwrap();
    let base=url::Url::parse("https://chromewebstore.google.com/").unwrap();
    let entries: Vec<_> = cards.captures_iter(html).collect();
    let mut seen=HashSet::new();let mut result=Vec::new();
    for (index,entry) in entries.iter().enumerate() {
        let id=&entry[1];
        let start=entry.get(0).unwrap().end();let end=entries.get(index+1).map_or(html.len(),|next|next.get(0).unwrap().start());
        let chunk=&html[start..end];
        // Require the Store's actual listing link and heading in the same card.
        if !link.captures_iter(chunk).any(|capture|base.join(&capture[1]).ok().is_some_and(|url|
            allowed(&url)&&url.path_segments().and_then(|mut parts|parts.next_back())==Some(id))) { continue; }
        if let Some(name)=heading.captures(chunk).map(|c|text(&c[1])).filter(|s|!s.is_empty()) {
            if seen.insert(id.to_string()) { result.push(item(id,name)); }
        }
        if result.len()==20 { break; }
    }
    if result.is_empty() && !html.to_lowercase().contains("no results") && !html.to_lowercase().contains("did not match") {
        return Err("Chrome Web Store results could not be read. Try again or choose Local search.".into());
    }
    Ok(json!(result))
}

pub fn search(query: &str) -> Result<Value,String> {
    let normalized=crate::normalize_lookup(query)?;
    let url=lookup_url(&normalized)?;
    let client=Client::builder().timeout(Duration::from_secs(20)).connect_timeout(Duration::from_secs(8))
        .user_agent(format!("Mozilla/5.0 (compatible; CRXLocalAnalyzer/{})",env!("CARGO_PKG_VERSION")))
        .redirect(Policy::custom(|attempt| if attempt.previous().len()<3 && allowed(attempt.url()) { attempt.follow() } else { attempt.error("Store redirect left the official Store host") }))
        .build().map_err(|e|e.to_string())?;
    let response=client.get(url).header("Accept-Language","en-US,en;q=0.8").send()
        .map_err(|_|"Chrome Web Store could not be reached. Check your connection or choose Local search.".to_string())?;
    if response.status().as_u16()==404 { return Ok(json!([])); }
    let response=response.error_for_status().map_err(|e|format!("Chrome Web Store lookup failed: {e}"))?;
    let fetched_url=response.url().clone();
    if !allowed(&fetched_url) { return Err("Store metadata came from an unexpected host".into()); }
    let mut bytes=Vec::new();response.take(MAX_HTML+1).read_to_end(&mut bytes).map_err(|e|e.to_string())?;
    if bytes.len()>MAX_HTML as usize { return Err("Store metadata exceeds the response limit".into()); }
    let result=parse(std::str::from_utf8(&bytes).map_err(|_|"Invalid Store page encoding")?,&fetched_url,crate::report_store::now_ms())?;
    if crate::valid_extension_id(&normalized)&&result.as_array().unwrap().iter().any(|item|item["id"]!=normalized) {
        return Err("The Store returned a different extension ID".into());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn store_urls_are_fixed_and_metadata_parsing_never_needs_local_records() {
        let id="mgijmajocgfcbeboacabfgobmjgjcoja";
        assert_eq!(lookup_url(id).unwrap().path(),format!("/detail/{id}"));
        let search=lookup_url("VPN & proxy").unwrap();assert_eq!(search.host_str(),Some(HOST));assert!(search.path().starts_with("/search/"));
        assert!(!allowed(&url::Url::parse("https://example.test/").unwrap()));
        assert!(!allowed(&url::Url::parse("http://chromewebstore.google.com/").unwrap()));
        let fixture=format!(r#"<h1>Search results</h1><div data-item-id="{id}"><a href="./detail/tool/{id}"></a><h2>Dictionary &amp; Tools &#x2713;</h2></div>"#);
        let result=parse(&fixture,&search,123).unwrap();assert_eq!(result[0]["name"],"Dictionary & Tools ✓");assert_eq!(result[0]["source_type"],"chrome_web_store");
        assert!(parse("<h1>Unavailable</h1>",&search,123).is_err());
        assert!(parse("<h1>No results found</h1>",&search,123).unwrap().as_array().unwrap().is_empty());
        let detail_html=format!(r#"<link rel="canonical" href="https://{HOST}/detail/name/{id}"><h1>Actual Store title</h1>"#);
        let detail=parse(&detail_html,&lookup_url(id).unwrap(),123).unwrap();assert_eq!(detail[0]["id"],id);
    }
}
