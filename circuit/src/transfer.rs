//! Transfer: `n` inputs to four outputs (the recipient's, two changes, the producer's fee note).

use crate::Streams;
use crate::hashes::{self, Value};
use crate::notes::{self, Field, Input, Invalid, MAX_INPUTS, Output, PublicOutputs, Statement, TEZ};

/// A transfer's witness: outputs 0 to 2 are the recipient's and the change, output 3 the producer's fee note.
#[derive(Clone)]
pub struct Transfer {
    pub auth_domain: Value,
    pub root: Value,
    pub fee: u64,
    pub primary_non_tez_asset: Value,
    pub inputs: Vec<Input>,
    pub outputs: [Output; 4],
}

impl Statement for Transfer {
    /// `auth_domain`, `root`, the nullifiers, the fee, the commitments, the memo hashes.
    fn public_outputs(&self) -> PublicOutputs {
        let mut fields = vec![Field::Value(self.auth_domain), Field::Value(self.root)];
        fields.extend(self.inputs.iter().map(|i| Field::Value(i.nullifier())));
        fields.push(Field::U64(self.fee));
        fields.extend(self.outputs.iter().map(|o| Field::Value(o.cm())));
        fields.extend(self.outputs.iter().map(|o| Field::Value(o.memo_ct_hash)));
        PublicOutputs {
            kind: hashes::kind::TRANSFER,
            n_inputs: self.inputs.len(),
            fields,
        }
    }

    fn check(&self) -> Result<PublicOutputs, Invalid> {
        let n = self.inputs.len();
        if n == 0 || n > MAX_INPUTS {
            return Err(Invalid::InputCount);
        }
        let producer = &self.outputs[3];
        if producer.asset != TEZ {
            return Err(Invalid::ProducerAsset);
        }
        if producer.v == 0 {
            return Err(Invalid::ProducerFeeZero);
        }
        let public = self.public_outputs();
        let sighash = public.sighash();
        let primary = &self.primary_non_tez_asset;
        notes::check_primary(primary)?;
        let (mut tez, mut prim) = (0i128, 0i128);
        for inp in &self.inputs {
            let tez_note = notes::is_tez(&inp.asset, primary)?;
            inp.check_spend(&self.root, &sighash)?;
            *(if tez_note { &mut tez } else { &mut prim }) += i128::from(inp.v);
        }
        notes::check_distinct(&self.inputs.iter().map(Input::nullifier).collect::<Vec<_>>())?;
        for out in &self.outputs {
            let tez_note = notes::is_tez(&out.asset, primary)?;
            *(if tez_note { &mut tez } else { &mut prim }) -= i128::from(out.v);
        }
        if tez != i128::from(self.fee) || prim != 0 {
            return Err(Invalid::Balance);
        }
        Ok(public)
    }

    fn streams(&self) -> Streams {
        let public = self.public_outputs();
        let mut s = Streams::default();
        notes::push_public(&mut s, &public);
        notes::push_primary(&mut s, &self.primary_non_tez_asset);
        notes::push_inputs(&mut s, &self.inputs, &public.sighash());
        for out in &self.outputs {
            s.push("out_note", notes::output_cells(out));
        }
        let ins: Vec<(u64, bool)> = self.inputs.iter().map(|i| (i.v, i.asset != TEZ)).collect();
        let mut outs: Vec<(u64, bool)> = self.outputs.iter().map(|o| (o.v, o.asset != TEZ)).collect();
        outs.push((self.fee, false));
        s.push("carries", notes::carries(&ins, &outs));
        s
    }
}
