//! The record of a zk-mode verification (`doc/zk-mode.md`, "The record"): the verifier's own code run over [`Sym`],
//! whose hidden values are nodes of a linear graph over the keys.
//!
//! - a scalar read while hidden is the node `c + key`, `c` the value sent;
//! - a public value stays a value, [`Sym::Const`];
//! - a linear step on hidden values is one new node, a constant plus at most two weighted terms;
//! - a product or an inverse of hidden values is an auxiliary value `v`, itself `c + key` for the `c` the proof sends
//!   after the main walk, and one row `a * b = v` or `a * v = 1`;
//! - an equality with a hidden side is one row `d * 1 = 0`.
//!
//! The rows are a rank-one system over the keys, and the record is a function of the proof's shape alone: whether a
//! value is hidden depends on where the protocol reads it, never on what it is, and nothing is merged or dropped by
//! value. The recorder is the thread's, for the duration of one walk ([`record`]).

use crate::VerifierError;
use crate::field::E;
use std::cell::RefCell;
use std::iter::{Product, Sum};
use std::ops::{Add, AddAssign, Mul, MulAssign};

/// A value of a recording walk: public, or a node of the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sym {
    Const(E),
    Node(u32),
}

/// A variable of the record, each an entry of the key vector: a dummy operand of the outer proof, the `i`-th hidden
/// scalar's pad, or the `j`-th auxiliary value's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Var {
    Dummy(u32),
    Hidden(u32),
    Aux(u32),
}

#[derive(Clone, Copy, Debug)]
enum Node {
    /// `constant + key(var)`.
    Var { var: Var, constant: E },
    /// `constant + a.1 node(a.0) + b.1 node(b.0)`.
    Lin {
        constant: E,
        a: (u32, E),
        b: Option<(u32, E)>,
    },
}

/// What an auxiliary value is.
#[derive(Clone, Copy, Debug)]
enum Aux {
    Product,
    Inverse,
}

/// A prover's keys, which make every node a value it knows.
#[derive(Clone, Debug, Default)]
pub struct Keys {
    pub dummies: Vec<E>,
    pub hidden: Vec<E>,
    pub aux: Vec<E>,
}

impl Keys {
    fn of(&self, var: Var) -> E {
        match var {
            Var::Dummy(i) => self.dummies[i as usize],
            Var::Hidden(i) => self.hidden[i as usize],
            Var::Aux(j) => self.aux[j as usize],
        }
    }
}

/// One walk's record.
#[derive(Debug, Default)]
pub struct Recorder {
    nodes: Vec<Node>,
    /// The rows `a * b = c`, in the order they are made.
    rows: Vec<[Sym; 3]>,
    /// The auxiliary values' nodes and kinds, in the order they are made.
    aux: Vec<(u32, Aux)>,
    /// The hidden scalars read.
    hidden: usize,
    /// A walk of a proof made of zeros, to count: a public check never fails.
    dry: bool,
    /// A prover's keys and every node's value.
    keys: Option<Keys>,
    values: Vec<E>,
}

thread_local! {
    static RECORDER: RefCell<Option<Recorder>> = const { RefCell::new(None) };
}

fn with<R>(f: impl FnOnce(&mut Recorder) -> R) -> R {
    RECORDER.with(|recorder| f(recorder.borrow_mut().as_mut().expect("a recording walk")))
}

/// Run `walk` with a fresh recorder: `dry` for a count over a proof of zeros, `keys` for a prover's record, whose nodes
/// it evaluates. Returns the walk's result and the record.
pub fn record<R>(dry: bool, keys: Option<Keys>, walk: impl FnOnce() -> R) -> (R, Recorder) {
    let fresh = Recorder {
        dry,
        keys,
        ..Recorder::default()
    };
    RECORDER.with(|recorder| {
        let mut recorder = recorder.borrow_mut();
        assert!(recorder.is_none(), "one recording walk at a time");
        *recorder = Some(fresh);
    });
    let _clear = Recording;
    let result = walk();
    let recorder = RECORDER.with(|recorder| recorder.take()).expect("the walk's recorder");
    (result, recorder)
}

/// Clears the thread's recorder when dropped, so that a walk that panics leaves none behind.
struct Recording;

impl Drop for Recording {
    fn drop(&mut self) {
        // The thread-local may already be gone if the thread is exiting.
        let _ = RECORDER.try_with(|recorder| recorder.take());
    }
}

impl Recorder {
    fn push(&mut self, node: Node) -> Sym {
        if let Some(keys) = &self.keys {
            let value = match node {
                Node::Var { var, constant } => constant + keys.of(var),
                Node::Lin { constant, a, b } => {
                    let mut value = constant + self.values[a.0 as usize] * a.1;
                    if let Some(b) = b {
                        value += self.values[b.0 as usize] * b.1;
                    }
                    value
                }
            };
            self.values.push(value);
        }
        self.nodes.push(node);
        Sym::Node((self.nodes.len() - 1) as u32)
    }

    fn lin(&mut self, constant: E, a: (u32, E), b: Option<(u32, E)>) -> Sym {
        self.push(Node::Lin { constant, a, b })
    }

    /// A new auxiliary value of `kind` whose value, for a prover, is `value`.
    fn aux(&mut self, kind: Aux, value: impl FnOnce(&Self) -> E) -> Sym {
        let j = self.aux.len() as u32;
        // A prover knows the value, and so the constant the proof will carry: the value plus its key.
        let constant = match &self.keys {
            Some(keys) => value(self) + keys.aux[j as usize],
            None => E::ZERO,
        };
        let node = self.push(Node::Var {
            var: Var::Aux(j),
            constant,
        });
        let Sym::Node(index) = node else { unreachable!() };
        self.aux.push((index, kind));
        node
    }

    fn value(&self, sym: Sym) -> E {
        match sym {
            Sym::Const(value) => value,
            Sym::Node(index) => self.values[index as usize],
        }
    }

    /// The hidden scalars read.
    pub fn hidden(&self) -> usize {
        self.hidden
    }

    /// The auxiliary values made.
    pub fn n_aux(&self) -> usize {
        self.aux.len()
    }

    /// The rows, in order.
    pub fn rows(&self) -> &[[Sym; 3]] {
        &self.rows
    }

    /// A prover's auxiliary values, which it sends hidden after the main walk.
    pub fn aux_values(&self) -> Vec<E> {
        self.aux.iter().map(|&(index, _)| self.values[index as usize]).collect()
    }

    /// A prover's value of `sym`.
    pub fn evaluate(&self, sym: Sym) -> E {
        self.value(sym)
    }

    /// The `j`-th auxiliary value's sent value, read after the main walk.
    pub fn set_aux_sent(&mut self, j: usize, sent: E) {
        let index = self.aux[j].0 as usize;
        let Node::Var { constant, .. } = &mut self.nodes[index] else {
            unreachable!("an auxiliary value is a key node")
        };
        *constant = sent;
    }

    /// The pull-back of weights on the nodes onto the keys: `sum_n weight[n] node(n) = constant + sum_v key[v] key(v)`.
    /// Returns the keys' weights, by variable kind (dummies, hidden, auxiliary), and the constant.
    pub fn pull_back(&self, mut weights: Vec<E>) -> ([Vec<E>; 3], E) {
        assert_eq!(weights.len(), self.nodes.len());
        let mut keys = [
            vec![E::ZERO; 6],
            vec![E::ZERO; self.hidden],
            vec![E::ZERO; self.aux.len()],
        ];
        let mut constant = E::ZERO;
        for (index, node) in self.nodes.iter().enumerate().rev() {
            let weight = weights[index];
            match *node {
                Node::Var { var, constant: c } => {
                    constant += weight * c;
                    let (kind, i) = match var {
                        Var::Dummy(i) => (0, i),
                        Var::Hidden(i) => (1, i),
                        Var::Aux(j) => (2, j),
                    };
                    keys[kind][i as usize] += weight;
                }
                Node::Lin { constant: c, a, b } => {
                    constant += weight * c;
                    weights[a.0 as usize] += weight * a.1;
                    if let Some(b) = b {
                        weights[b.0 as usize] += weight * b.1;
                    }
                }
            }
        }
        (keys, constant)
    }

    /// How many nodes the record holds.
    pub fn n_nodes(&self) -> usize {
        self.nodes.len()
    }
}

/// The `key`-th hidden scalar, sent as `sent`.
pub(crate) fn hidden(sent: E, key: usize) -> Sym {
    with(|r| {
        assert_eq!(key, r.hidden, "hidden scalars are read in order");
        r.hidden += 1;
        r.push(Node::Var {
            var: Var::Hidden(key as u32),
            constant: sent,
        })
    })
}

pub(crate) fn require_eq(left: Sym, right: Sym, error: VerifierError) -> Result<(), VerifierError> {
    match (left, right) {
        (Sym::Const(a), Sym::Const(b)) => {
            if with(|r| r.dry) {
                Ok(())
            } else {
                crate::require(a == b, error)
            }
        }
        _ => {
            let difference = left + right;
            with(|r| r.rows.push([difference, Sym::Const(E::ONE), Sym::Const(E::ZERO)]));
            Ok(())
        }
    }
}

pub(crate) fn require_nonzero(value: Sym, error: VerifierError) -> Result<(), VerifierError> {
    match value {
        Sym::Const(a) => {
            if with(|r| r.dry) {
                Ok(())
            } else {
                crate::require(a != E::ZERO, error)
            }
        }
        Sym::Node(_) => {
            with(|r| {
                let inverse = r.aux(Aux::Inverse, |r| r.value(value).inv());
                r.rows.push([value, inverse, Sym::Const(E::ONE)]);
            });
            Ok(())
        }
    }
}

impl From<E> for Sym {
    fn from(value: E) -> Self {
        Sym::Const(value)
    }
}

impl Add for Sym {
    type Output = Sym;
    fn add(self, rhs: Sym) -> Sym {
        match (self, rhs) {
            (Sym::Const(a), Sym::Const(b)) => Sym::Const(a + b),
            (Sym::Const(c), Sym::Node(n)) | (Sym::Node(n), Sym::Const(c)) => with(|r| r.lin(c, (n, E::ONE), None)),
            (Sym::Node(a), Sym::Node(b)) => with(|r| r.lin(E::ZERO, (a, E::ONE), Some((b, E::ONE)))),
        }
    }
}

impl AddAssign for Sym {
    fn add_assign(&mut self, rhs: Sym) {
        *self = *self + rhs;
    }
}

impl Mul<E> for Sym {
    type Output = Sym;
    fn mul(self, rhs: E) -> Sym {
        match self {
            Sym::Const(a) => Sym::Const(a * rhs),
            Sym::Node(n) => with(|r| r.lin(E::ZERO, (n, rhs), None)),
        }
    }
}

impl Mul for Sym {
    type Output = Sym;
    fn mul(self, rhs: Sym) -> Sym {
        match (self, rhs) {
            (Sym::Const(a), b) => b * a,
            (a, Sym::Const(b)) => a * b,
            _ => with(|r| {
                let product = r.aux(Aux::Product, |r| r.value(self) * r.value(rhs));
                r.rows.push([self, rhs, product]);
                product
            }),
        }
    }
}

impl MulAssign for Sym {
    fn mul_assign(&mut self, rhs: Sym) {
        *self = *self * rhs;
    }
}

impl Sum for Sym {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Sym::Const(E::ZERO), Add::add)
    }
}

impl<'a> Sum<&'a Sym> for Sym {
    fn sum<I: Iterator<Item = &'a Sym>>(iter: I) -> Self {
        iter.copied().sum()
    }
}

impl Product for Sym {
    fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Sym::Const(E::ONE), Mul::mul)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::Value;

    fn e(c: u64) -> E {
        E::new(c, c.rotate_left(17) ^ 0x55, c.rotate_left(31) ^ 0x33)
    }

    /// A prover's record evaluates every node; the rows hold at its values; and the pull-back of any weights equals
    /// the weighted node values.
    #[test]
    fn rows_hold_and_pull_back_matches() {
        let keys = Keys {
            dummies: vec![E::ZERO; 6],
            hidden: vec![e(11), e(12), e(13)],
            aux: vec![e(21), e(22), e(23)],
        };
        let (syms, recorder) = record(false, Some(keys), || {
            let x: Vec<Sym> = (0..3).map(|i| hidden(e(i + 1), i as usize)).collect();
            let a = x[0] * e(5) + x[1];
            let b = a * x[2] + Sym::Const(e(7));
            let c = b.square();
            require_nonzero(c, VerifierError::BusCountZero).unwrap();
            vec![a, b, c]
        });
        assert_eq!(recorder.n_aux(), 3);
        for row in recorder.rows() {
            assert_eq!(
                recorder.evaluate(row[0]) * recorder.evaluate(row[1]),
                recorder.evaluate(row[2])
            );
        }
        let hidden_values: Vec<E> = (0..3).map(|i| e(i + 1) + e(11 + i)).collect();
        assert_eq!(recorder.evaluate(syms[0]), hidden_values[0] * e(5) + hidden_values[1]);
        let weights: Vec<E> = (0..recorder.n_nodes() as u64).map(|i| e(100 + i)).collect();
        let direct: E = (0..recorder.n_nodes()).map(|n| weights[n] * recorder.values[n]).sum();
        let (pulled, constant) = recorder.pull_back(weights);
        let all_keys = [vec![E::ZERO; 6], vec![e(11), e(12), e(13)], vec![e(21), e(22), e(23)]];
        let via_keys: E = (pulled.iter().flatten())
            .zip(all_keys.iter().flatten())
            .map(|(&w, &k)| w * k)
            .sum::<E>()
            + constant;
        assert_eq!(direct, via_keys);
    }

    /// A walk that panics leaves no recorder behind: the next walk on the thread records afresh.
    #[test]
    fn a_panicking_walk_clears_its_recorder() {
        let panicked = std::panic::catch_unwind(|| record(true, None, || panic!("the walk fails")));
        assert!(panicked.is_err());
        assert!(RECORDER.with(|recorder| recorder.borrow().is_none()));
        let ((), recorder) = record(true, None, || ());
        assert_eq!(recorder.n_nodes(), 0);
    }
}
