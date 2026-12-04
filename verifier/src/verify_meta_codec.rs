use std::str;

use crate::bundle::VerifyMeta;

const VERIFY_META_MAGIC: &[u8; 4] = b"TVM2";

pub fn encode(meta: &VerifyMeta) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    out.extend_from_slice(VERIFY_META_MAGIC);

    push_u32(&mut out, meta.circuit_pow_bits);
    push_u32(&mut out, meta.circuit_fri_log_blowup);
    push_u32(&mut out, meta.circuit_fri_log_last_layer);
    push_len(&mut out, meta.circuit_fri_n_queries)?;
    push_u32(&mut out, meta.circuit_fri_fold_step);
    push_u32(&mut out, meta.circuit_trace_lifting_log_size);
    push_u32(&mut out, meta.circuit_preprocessed_lifting_log_size);
    push_vec_string(&mut out, &meta.preprocessed_column_ids)?;
    push_vec_u32(&mut out, &meta.preprocessed_column_log_sizes)?;
    push_len(&mut out, meta.preprocessed_root.len())?;
    out.extend_from_slice(&meta.preprocessed_root);
    push_len(&mut out, meta.max_uncompressed_proof_bytes)?;

    Ok(out)
}

pub fn decode(bytes: &[u8]) -> Result<VerifyMeta, String> {
    let mut cursor = Cursor::new(bytes);
    if cursor.take_exact(VERIFY_META_MAGIC.len(), "invalid verify_meta header")?
        != VERIFY_META_MAGIC
    {
        return Err("invalid verify_meta header".into());
    }

    let meta = VerifyMeta {
        circuit_pow_bits: cursor.take_u32("invalid verify_meta circuit_pow_bits")?,
        circuit_fri_log_blowup: cursor.take_u32("invalid verify_meta circuit_fri_log_blowup")?,
        circuit_fri_log_last_layer: cursor
            .take_u32("invalid verify_meta circuit_fri_log_last_layer")?,
        circuit_fri_n_queries: cursor.take_len("invalid verify_meta circuit_fri_n_queries")?,
        circuit_fri_fold_step: cursor.take_u32("invalid verify_meta circuit_fri_fold_step")?,
        circuit_trace_lifting_log_size: cursor
            .take_u32("invalid verify_meta circuit_trace_lifting_log_size")?,
        circuit_preprocessed_lifting_log_size: cursor
            .take_u32("invalid verify_meta circuit_preprocessed_lifting_log_size")?,
        preprocessed_column_ids: cursor
            .take_vec_string("invalid verify_meta preprocessed_column_ids")?,
        preprocessed_column_log_sizes: cursor
            .take_vec_u32("invalid verify_meta preprocessed_column_log_sizes")?,
        preprocessed_root: {
            let len = cursor.take_len("invalid verify_meta preprocessed_root")?;
            cursor
                .take_exact(len, "invalid verify_meta preprocessed_root")?
                .to_vec()
        },
        max_uncompressed_proof_bytes: cursor
            .take_len("invalid verify_meta max_uncompressed_proof_bytes")?,
    };

    if !cursor.is_empty() {
        return Err("invalid verify_meta trailing bytes".into());
    }

    Ok(meta)
}

fn push_len(out: &mut Vec<u8>, value: usize) -> Result<(), String> {
    push_u32(
        out,
        u32::try_from(value).map_err(|_| "verify_meta field too large".to_string())?,
    );
    Ok(())
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}


fn push_vec_u32(out: &mut Vec<u8>, values: &[u32]) -> Result<(), String> {
    push_len(out, values.len())?;
    for value in values {
        push_u32(out, *value);
    }
    Ok(())
}



fn push_vec_string(out: &mut Vec<u8>, values: &[String]) -> Result<(), String> {
    push_len(out, values.len())?;
    for value in values {
        push_len(out, value.len())?;
        out.extend_from_slice(value.as_bytes());
    }
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn take_exact(&mut self, len: usize, err: &'static str) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(len).ok_or_else(|| err.to_string())?;
        if end > self.bytes.len() {
            return Err(err.into());
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }


    fn take_u32(&mut self, err: &'static str) -> Result<u32, String> {
        let bytes = self.take_exact(4, err)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn take_len(&mut self, err: &'static str) -> Result<usize, String> {
        usize::try_from(self.take_u32(err)?).map_err(|_| err.to_string())
    }


    fn take_vec_u32(&mut self, err: &'static str) -> Result<Vec<u32>, String> {
        let len = self.take_len(err)?;
        let mut values = Vec::with_capacity(len);
        for _ in 0..len {
            values.push(self.take_u32(err)?);
        }
        Ok(values)
    }



    fn take_vec_string(&mut self, err: &'static str) -> Result<Vec<String>, String> {
        let len = self.take_len(err)?;
        let mut values = Vec::with_capacity(len);
        for _ in 0..len {
            let string_len = self.take_len(err)?;
            let bytes = self.take_exact(string_len, err)?;
            let value = str::from_utf8(bytes).map_err(|_| err.to_string())?;
            values.push(value.to_owned());
        }
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};
    use crate::bundle::VerifyMeta;

    #[test]
    fn verify_meta_codec_roundtrips() {
        let meta = VerifyMeta {
            circuit_pow_bits: 15,
            circuit_fri_log_blowup: 16,
            circuit_fri_log_last_layer: 17,
            circuit_fri_n_queries: 18,
            circuit_fri_fold_step: 19,
            circuit_trace_lifting_log_size: 20,
            circuit_preprocessed_lifting_log_size: 21,
            preprocessed_column_ids: vec!["alpha".into(), "beta".into()],
            preprocessed_column_log_sizes: vec![4, 5],
            preprocessed_root: (0..32).collect(),
            max_uncompressed_proof_bytes: 1234,
        };
        let encoded = encode(&meta).unwrap();
        assert_eq!(decode(&encoded).unwrap(), meta);
    }

    #[test]
    fn verify_meta_codec_rejects_invalid_header() {
        match decode(&[1, 2, 3]) {
            Ok(_) => panic!("expected invalid verify_meta header to fail"),
            Err(err) => assert!(err.contains("invalid verify_meta")),
        }
    }
}
