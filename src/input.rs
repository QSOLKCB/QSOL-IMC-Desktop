//! Strict wire ingress. Detect duplicate keys before any JSON map can collapse them.
use std::collections::BTreeSet;
use std::fmt;

use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::contracts::{Action, ContractError, ProposedAction};

const MAX_BYTES: usize = 32 * 1024;
const MAX_DEPTH: usize = 12;
const MAX_ITEMS: usize = 256;

struct Unique;

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Self)
    }
}

impl<'de> Visitor<'de> for Unique {
    type Value = Self;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unique keys and exact integers")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self, M::Error> {
        let mut keys = BTreeSet::new();
        while let Some(k) = map.next_key::<String>()? {
            if keys.len() >= MAX_ITEMS || !keys.insert(k) {
                return Err(M::Error::custom("duplicate or excessive keys"));
            }
            map.next_value::<Self>()?;
        }
        Ok(self)
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self, S::Error> {
        let mut count = 0;
        while seq.next_element::<Self>()?.is_some() {
            count += 1;
            if count > MAX_ITEMS {
                return Err(S::Error::custom("too many items"));
            }
        }
        Ok(self)
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_i64<E: Error>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_u64<E: Error>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_str<E: Error>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_unit<E: Error>(self) -> Result<Self, E> {
        Ok(self)
    }
}

pub fn parse(json: &str) -> Result<Action, ContractError> {
    if json.len() > MAX_BYTES {
        return Err(ContractError::InvalidInput);
    }
    serde_json::from_str::<Unique>(json).map_err(|_| ContractError::InvalidInput)?;
    serde_json::from_str::<ProposedAction>(json)
        .map_err(|_| ContractError::InvalidInput)?
        .normalize()
}

fn bounded(value: &Value, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match value {
        Value::Array(items) => {
            items.len() <= MAX_ITEMS && items.iter().all(|v| bounded(v, depth + 1))
        }
        Value::Object(items) => {
            items.len() <= MAX_ITEMS && items.values().all(|v| bounded(v, depth + 1))
        }
        Value::Number(n) => n
            .as_i64()
            .is_some_and(|i| i.unsigned_abs() <= 9_007_199_254_740_991),
        _ => true,
    }
}

pub(crate) fn validate(proposal: &ProposedAction) -> Result<(), ContractError> {
    if proposal.args.len() > MAX_ITEMS
        || proposal.credential_handles.len() > 16
        || proposal.credential_handles.iter().any(|v| v.len() > 256)
        || !proposal.args.values().all(|v| bounded(v, 1))
        || serde_json::to_vec(proposal)
            .map_err(|_| ContractError::Serialization)?
            .len()
            > MAX_BYTES
    {
        return Err(ContractError::InvalidInput);
    }
    Ok(())
}
