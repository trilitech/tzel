//! Unshield: `n` inputs to a public withdrawal `v_pub` of `asset_pub` to `recipient`, up to two change notes and the
//! producer's fee note.

use crate::Streams;
use crate::hashes::{self, Value};
use crate::notes::{self, Field, Input, Invalid, MAX_INPUTS, Output, PublicOutputs, Statement, TEZ};
use lean_primitives::field::F128;

/// A change slot. A disabled one has every field zero and commits to zero.
#[derive(Clone, Default)]
pub struct ChangeSlot {
    pub has_change: bool,
    pub note: Output,
}

impl ChangeSlot {
    /// The slot's commitment, zero when disabled.
    pub fn cm(&self) -> Value {
        if self.has_change { self.note.cm() } else { [0; 32] }
    }
}

#[derive(Clone)]
pub struct Unshield {
    pub auth_domain: Value,
    pub root: Value,
    pub v_pub: u64,
    pub asset_pub: Value,
    pub fee: u64,
    pub recipient: Value,
    pub primary_non_tez_asset: Value,
    pub inputs: Vec<Input>,
    pub change: [ChangeSlot; 2],
    pub fee_note: Output,
}

impl Statement for Unshield {
    /// `auth_domain`, `root`, the nullifiers, `v_pub`, `asset_pub`, the fee, `recipient`, then each change slot's
    /// commitment and memo hash, then the fee note's.
    fn public_outputs(&self) -> PublicOutputs {
        let mut fields = vec![Field::Value(self.auth_domain), Field::Value(self.root)];
        fields.extend(self.inputs.iter().map(|i| Field::Value(i.nullifier())));
        fields.extend([
            Field::U64(self.v_pub),
            Field::Value(self.asset_pub),
            Field::U64(self.fee),
            Field::Value(self.recipient),
        ]);
        for slot in &self.change {
            fields.extend([Field::Value(slot.cm()), Field::Value(slot.note.memo_ct_hash)]);
        }
        fields.extend([
            Field::Value(self.fee_note.cm()),
            Field::Value(self.fee_note.memo_ct_hash),
        ]);
        PublicOutputs {
            kind: hashes::kind::UNSHIELD,
            n_inputs: self.inputs.len(),
            fields,
        }
    }

    fn check(&self) -> Result<PublicOutputs, Invalid> {
        let n = self.inputs.len();
        if n == 0 || n > MAX_INPUTS {
            return Err(Invalid::InputCount);
        }
        if self.fee_note.asset != TEZ {
            return Err(Invalid::ProducerAsset);
        }
        if self.fee_note.v == 0 {
            return Err(Invalid::ProducerFeeZero);
        }
        if self.v_pub == 0 {
            return Err(Invalid::PublicAmountZero);
        }
        let primary = &self.primary_non_tez_asset;
        notes::check_primary(primary)?;
        let pub_tez = notes::is_tez(&self.asset_pub, primary)?;
        let (mut tez, mut prim) = (0i128, 0i128);
        for slot in &self.change {
            let tez_note = notes::is_tez(&slot.note.asset, primary)?;
            if !slot.has_change {
                let n = &slot.note;
                let zero = [0; 32];
                if n.v != 0
                    || [n.memo_ct_hash, n.d_j, n.rseed, n.auth_root, n.nk_tag, n.asset] != [zero; 6]
                    || n.auth_id != [0; 16]
                {
                    return Err(Invalid::DisabledChangeSlot);
                }
            }
            *(if tez_note { &mut tez } else { &mut prim }) -= i128::from(slot.note.v);
        }
        tez -= i128::from(self.fee_note.v);
        *(if pub_tez { &mut tez } else { &mut prim }) -= i128::from(self.v_pub);
        let public = self.public_outputs();
        let sighash = public.sighash();
        for inp in &self.inputs {
            let tez_note = notes::is_tez(&inp.asset, primary)?;
            inp.check_spend(&self.root, &sighash)?;
            *(if tez_note { &mut tez } else { &mut prim }) += i128::from(inp.v);
        }
        notes::check_distinct(&self.inputs.iter().map(Input::nullifier).collect::<Vec<_>>())?;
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
        s.push("pub_route", vec![notes::route(&self.asset_pub)]);
        notes::push_inputs(&mut s, &self.inputs, &public.sighash());
        for slot in &self.change {
            s.push("out_note", notes::output_cells(&slot.note));
            s.push("has_change", vec![F128::from(u128::from(slot.has_change))]);
        }
        s.push("out_note", notes::output_cells(&self.fee_note));
        let ins: Vec<(u64, bool)> = self.inputs.iter().map(|i| (i.v, i.asset != TEZ)).collect();
        let mut outs: Vec<(u64, bool)> = self.change.iter().map(|c| (c.note.v, c.note.asset != TEZ)).collect();
        outs.extend([
            (self.fee_note.v, false),
            (self.v_pub, self.asset_pub != TEZ),
            (self.fee, false),
        ]);
        s.push("carries", notes::carries(&ins, &outs));
        s
    }
}
