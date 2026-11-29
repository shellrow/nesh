//! Linux nexthop objects supplement routes carrying RTA_NH_ID. The pinned
//! route crate decodes the reference but has no RTM_GETNEXTHOP message type.
use super::*;
use std::collections::HashMap;

#[derive(Clone, Default)]
struct Object {
    id: u32,
    index: Option<u32>,
    gateway: Option<IpAddr>,
    blackhole: bool,
    flags: u32,
    members: Vec<(u32, u16)>,
    group_type: Option<u16>,
}
impl NetlinkSerializable for Object {
    fn message_type(&self) -> u16 {
        106
    } // RTM_GETNEXTHOP
    fn buffer_len(&self) -> usize {
        8
    } // struct nhmsg, AF_UNSPEC dump
    fn serialize(&self, buf: &mut [u8]) {
        buf.fill(0);
    }
}

impl NetlinkDeserializable for Object {
    type Error = io::Error;
    fn deserialize(header: &NetlinkHeader, bytes: &[u8]) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid rtnetlink nexthop object",
            )
        };
        if header.message_type != 104 || bytes.len() < 8 {
            return Err(invalid());
        }
        let mut obj = Self {
            flags: u32::from_ne_bytes(bytes[4..8].try_into().unwrap()),
            ..Self::default()
        };
        for attr in NlasIterator::new(&bytes[8..]) {
            let attr = attr.map_err(|_| invalid())?;
            let value = attr.value();
            let number = || {
                value
                    .try_into()
                    .map(u32::from_ne_bytes)
                    .map_err(|_| invalid())
            };
            match attr.kind() {
                1 => obj.id = number()?,
                2 => {
                    let (members, remainder) = value.as_chunks::<8>();
                    if !remainder.is_empty() || members.is_empty() {
                        return Err(invalid());
                    }
                    for m in members {
                        obj.members.push((
                            u32::from_ne_bytes(m[..4].try_into().unwrap()),
                            1 + u16::from(m[4]),
                        ));
                    }
                }
                3 => {
                    obj.group_type =
                        Some(u16::from_ne_bytes(value.try_into().map_err(|_| invalid())?))
                }
                4 => obj.blackhole = true,
                5 => obj.index = Some(number()?),
                6 => {
                    obj.gateway = Some(match bytes[0] as i32 {
                        libc::AF_INET => {
                            IpAddr::from(<[u8; 4]>::try_from(value).map_err(|_| invalid())?)
                        }
                        libc::AF_INET6 => {
                            IpAddr::from(<[u8; 16]>::try_from(value).map_err(|_| invalid())?)
                        }
                        _ => return Err(invalid()),
                    })
                }
                _ => {}
            }
        }
        if obj.id == 0 {
            return Err(invalid());
        }
        Ok(obj)
    }
}
impl Object {
    fn hop(&self, weight: Option<u16>) -> Value {
        let mut row = super::hop(self.index, self.gateway, weight);
        row["native"] = json!([{"name":"nexthop_id","value":self.id.to_string()},
            {"name":"flags","value":self.flags.to_string()}]);
        row
    }
}
pub(super) fn resolve(rows: &mut [Value]) -> Result<()> {
    let refs: Vec<_> = rows
        .iter()
        .enumerate()
        .filter_map(|(i, r)| {
            r["native"]
                .as_array()?
                .iter()
                .find(|a| a["name"] == "nexthop_id")
                .and_then(|a| a["value"].as_str()?.parse::<u32>().ok())
                .map(|id| (i, id))
        })
        .collect();
    if refs.is_empty() {
        return Ok(());
    }
    let objects: HashMap<_, _> = super::exchange(Object::default(), 0, true)?
        .into_iter()
        .map(|o| (o.id, o))
        .collect();
    let lookup = |id: &u32| {
        objects.get(id).ok_or_else(|| {
            Error::conflict("Referenced nexthop object disappeared during the route dump")
        })
    };
    for (index, id) in refs {
        let obj = lookup(&id)?;
        let row = &mut rows[index];
        if obj.blackhole {
            row["type"] = json!("blackhole");
            row["hops"] = json!([]);
        } else if obj.members.is_empty() {
            row["hops"] = json!([obj.hop(None)]);
        } else {
            let mut hops = Vec::with_capacity(obj.members.len());
            for (id, weight) in &obj.members {
                hops.push(lookup(id)?.hop(Some(*weight)));
            }
            row["hops"] = json!(hops);
            if let Some(ty) = obj.group_type {
                row["native"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"name":"nexthop_group_type","value":ty.to_string()}));
            }
        }
    }
    Ok(())
}
