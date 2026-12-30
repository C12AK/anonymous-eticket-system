use protocol_reference::{REFERENCE_VECTOR_SEED, reference_vector, reference_vector_digest};

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

fn main() {
    let vector = reference_vector().unwrap();
    let presentation = vector.presentation.encode().unwrap();
    println!(
        "{{\"seed\":\"{}\",\"K\":2,\"N\":4,\"public_keys\":[{}],\"presentation\":\"{}\",\"sha256\":\"{}\"}}",
        hex(&REFERENCE_VECTOR_SEED),
        vector
            .public_keys
            .keys()
            .iter()
            .map(|key| {
                format!(
                    "{{\"g1\":\"{}\",\"g2\":\"{}\"}}",
                    hex(&key.g1),
                    hex(&key.g2)
                )
            })
            .collect::<Vec<_>>()
            .join(","),
        hex(&presentation),
        hex(&reference_vector_digest()),
    );
}
