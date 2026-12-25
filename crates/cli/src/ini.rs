pub fn section(line: &str) -> Option<String> {
    let (name, _) = line.trim().strip_prefix('[')?.rsplit_once(']')?;
    Some(name.split_whitespace().collect::<Vec<_>>().join(" "))
}

pub fn key_value(line: &str) -> Option<(String, &str)> {
    let line = line.trim();
    if line.starts_with(['#', ';']) {
        return None;
    }
    let (key, value) = line.split_once(['=', ':'])?;
    Some((key.trim().to_ascii_lowercase(), value.trim()))
}
