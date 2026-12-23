//! Match already recorded Defender PUA findings, independently of file cleanup.
//! Rule text is never interpolated into a Windows query.
use crate::library::Detection;
use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Finding<'a> {
    pub rule: &'a Detection,
    pub events: usize,
}

fn matches<'a>(rules: &'a [Detection], counts: &HashMap<String, usize>) -> Vec<Finding<'a>> {
    rules
        .iter()
        .filter_map(|rule| {
            let events = rule
                .detect
                .defender_any_of
                .iter()
                .map(|name| counts.get(&name.to_ascii_lowercase()).copied().unwrap_or(0))
                .sum::<usize>();
            (events >= usize::from(rule.detect.min_events)).then_some(Finding { rule, events })
        })
        .collect()
}

#[cfg(windows)]
pub(crate) fn report(log: &mut crate::cleanup::Run, rules: &[Detection]) -> std::io::Result<()> {
    if rules.is_empty() {
        return Ok(());
    }
    let mut counts = HashMap::new();
    let result = events::visit(|name| {
        if name
            .get(.."PUA:Win32/".len())
            .is_some_and(|p| p.eq_ignore_ascii_case("PUA:Win32/"))
        {
            *counts.entry(name.to_ascii_lowercase()).or_insert(0) += 1;
        }
    });
    let findings = matches(rules, &counts);
    for f in &findings {
        log.alert(&f.rule.label, f.events)?;
    }
    let status = match result {
        Ok(true) => "complete".to_owned(),
        Ok(false) => "partial, event limit reached".to_owned(),
        Err(e) => format!("incomplete, {e}"),
    };
    log.note(&format!(
        "ALERT HISTORY | Defender | last 7 days | rules={} | matched={} | {status}",
        rules.len(),
        findings.len()
    ))
}

#[cfg(windows)]
mod events {
    use std::{io, time::Instant};
    use windows::{
        Win32::{Foundation::ERROR_NO_MORE_ITEMS, System::EventLog::*},
        core::w,
    };
    struct Handle(EVT_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }

    fn context() -> io::Result<Handle> {
        let fields = [w!("Event/EventData/Data[@Name='Threat Name']")];
        unsafe { EvtCreateRenderContext(Some(&fields), EvtRenderContextValues.0) }
            .map(Handle)
            .map_err(io::Error::other)
    }

    fn threat_name(buffer: &[EVT_VARIANT], used: usize) -> io::Result<String> {
        let bad = || io::Error::other("Invalid Defender event field");
        let value = buffer.first().ok_or_else(bad)?;
        if used < size_of::<EVT_VARIANT>()
            || used > size_of_val(buffer)
            || value.Type != EvtVarTypeString.0 as u32
        {
            return Err(bad());
        }
        // EvtRender places the counted variants and their data inside this
        // caller-owned buffer. Bound the UTF-16 read to that storage.
        let ptr = unsafe { value.Anonymous.StringVal.0 };
        let off = (ptr as usize)
            .checked_sub(buffer.as_ptr() as usize)
            .ok_or_else(bad)?;
        if off < size_of::<EVT_VARIANT>() || off >= used || !off.is_multiple_of(2) {
            return Err(bad());
        }
        let chars = unsafe { std::slice::from_raw_parts(ptr, (used - off) / 2) };
        let end = chars.iter().position(|u| *u == 0).ok_or_else(bad)?;
        String::from_utf16(&chars[..end]).map_err(io::Error::other)
    }

    // A fixed source, event, time window and field. Never collect paths,
    // command lines, account names, full event text or action instructions.
    pub(super) fn visit(mut accept: impl FnMut(&str)) -> io::Result<bool> {
        let context = context()?;
        let source = w!("Microsoft-Windows-Windows Defender/Operational");
        let query = w!(
            "*[System[Provider[@Name='Microsoft-Windows-Windows Defender'] and EventID=1116 and TimeCreated[timediff(@SystemTime) <= 604800000]]]"
        );
        let results = Handle(
            unsafe {
                EvtQuery(
                    None,
                    source,
                    query,
                    EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
                )
            }
            .map_err(io::Error::other)?,
        );
        let start = Instant::now();
        let mut buffer = vec![EVT_VARIANT::default(); 256];
        for _ in 0..1024 {
            if start.elapsed().as_millis() > 2000 {
                return Err(io::Error::other("event read time limit reached"));
            }
            let mut item = [0isize];
            let mut returned = 0;
            match unsafe { EvtNext(results.0, &mut item, 250, 0, &mut returned) } {
                Err(e) if e.code() == ERROR_NO_MORE_ITEMS.to_hresult() => return Ok(true),
                Err(e) => return Err(io::Error::other(e)),
                Ok(()) => {}
            }
            let event = Handle(EVT_HANDLE(item[0]));
            if returned != 1 || event.0.is_invalid() {
                return Err(io::Error::other("Missing event"));
            }
            let (mut used, mut count) = (0, 0);
            unsafe {
                EvtRender(
                    Some(context.0),
                    event.0,
                    EvtRenderEventValues.0,
                    size_of_val(buffer.as_slice()) as u32,
                    Some(buffer.as_mut_ptr().cast()),
                    &mut used,
                    &mut count,
                )
            }
            .map_err(io::Error::other)?;
            if count != 1 {
                return Err(io::Error::other("Missing alert name"));
            }
            accept(&threat_name(&buffer, used as usize)?);
        }
        Ok(false)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn context_and_bounded_field_without_reading_live_events() {
            let _ctx = context().unwrap();
            let mut buf = [EVT_VARIANT::default(); 16];
            assert!(threat_name(&buf, 32).is_err());
            let start = size_of::<EVT_VARIANT>();
            let dst = buf.as_mut_ptr().wrapping_add(1).cast::<u16>();
            buf[0].Type = EvtVarTypeString.0 as u32;
            buf[0].Anonymous.StringVal = windows::core::PCWSTR(dst);
            let name = "PUA:Win32/Example";
            let units: Vec<u16> = name.encode_utf16().chain([0]).collect();
            unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), dst, units.len()) };
            let len = start + units.len() * 2;
            assert_eq!(threat_name(&buf, len).unwrap(), name);
            for size in [0, start, len - 2, size_of_val(&buf) + 1] {
                assert!(threat_name(&buf, size).is_err());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_alert_or_threshold_only() {
        let mut rule: Detection = serde_json::from_str(
            r#"{
            "id":"example","label":"Example",
            "detect":{"defenderAnyOf":["PUA:Win32/Example"],"minEvents":1},
            "source":"https://example.org/alert"
        }"#,
        )
        .unwrap();
        rule.validate().unwrap();
        let counts = HashMap::from([("pua:win32/example".to_owned(), 1)]);
        assert_eq!(matches(std::slice::from_ref(&rule), &counts)[0].events, 1);
        for other in ["Example", "PUA:Win32/Example.Other", "WPS Office", ""] {
            assert!(
                matches(
                    std::slice::from_ref(&rule),
                    &HashMap::from([(other.to_ascii_lowercase(), 10)]),
                )
                .is_empty()
            );
        }
        rule.detect.min_events = 2;
        rule.detect.defender_any_of =
            vec!["PUA:Win32/Example".into(), "PUA:Win32/Example.B".into()];
        rule.validate().unwrap();
        let mut counts = HashMap::from([("pua:win32/example".to_owned(), 1)]);
        assert!(matches(std::slice::from_ref(&rule), &counts).is_empty());
        counts.insert("pua:win32/example.b".into(), 1);
        assert_eq!(matches(&[rule], &counts)[0].events, 2);
    }
}
