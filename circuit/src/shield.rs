//! Shield: a public deposit's note and the producer's fee note, authorized by the depositor's LMS key, whose
//! `pubkey_hash` the deposit names.

use crate::hashes::{self, LmsId, Value};
use crate::notes::{self, Field, Invalid, LmsSignature, Output, PublicOutputs, Statement, TEZ};
use crate::{Streams, cells};

#[derive(Clone)]
pub struct Shield {
    pub auth_domain: Value,
    pub pubkey_hash: Value,
    pub fee: u64,
    /// The deposit's note, owned by the depositor: its `auth_root` and `auth_id` are the signing key's.
    pub note: Output,
    pub blind: Value,
    pub sig: LmsSignature,
    pub producer: Output,
}

impl Shield {
    /// The depositor's `pubkey_hash`.
    pub fn derive_pubkey_hash(auth_domain: &Value, auth_root: &Value, id: &LmsId, blind: &Value) -> Value {
        hashes::pubkey_hash(auth_domain, auth_root, id, blind)
    }
}

impl Statement for Shield {
    /// `auth_domain`, `pubkey_hash`, `v_note`, the fee, `producer_fee`, the two commitments, the two memo hashes,
    /// `asset_new`.
    fn public_outputs(&self) -> PublicOutputs {
        PublicOutputs {
            kind: hashes::kind::SHIELD,
            n_inputs: 0,
            fields: vec![
                Field::Value(self.auth_domain),
                Field::Value(self.pubkey_hash),
                Field::U64(self.note.v),
                Field::U64(self.fee),
                Field::U64(self.producer.v),
                Field::Value(self.note.cm()),
                Field::Value(self.producer.cm()),
                Field::Value(self.note.memo_ct_hash),
                Field::Value(self.producer.memo_ct_hash),
                Field::Value(self.note.asset),
            ],
        }
    }

    fn check(&self) -> Result<PublicOutputs, Invalid> {
        if self.producer.asset != TEZ {
            return Err(Invalid::ProducerAsset);
        }
        if self.producer.v == 0 {
            return Err(Invalid::ProducerFeeZero);
        }
        let n = &self.note;
        if Self::derive_pubkey_hash(&self.auth_domain, &n.auth_root, &n.auth_id, &self.blind) != self.pubkey_hash {
            return Err(Invalid::PubkeyHash);
        }
        let public = self.public_outputs();
        notes::check_signature(&n.auth_root, &n.auth_id, &self.sig, &public.sighash())?;
        Ok(public)
    }

    fn streams(&self) -> Streams {
        let public = self.public_outputs();
        let mut s = Streams::default();
        notes::push_public(&mut s, &public);
        s.push("out_note", notes::output_cells(&self.note));
        s.push("out_note", notes::output_cells(&self.producer));
        s.push("blind", cells(&self.blind).to_vec());
        notes::push_lms(&mut s, &self.note.auth_id, &self.sig, &public.sighash());
        s
    }
}
