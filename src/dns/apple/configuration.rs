// SystemConfiguration objects with Create/Copy ownership follow the Core Foundation
// retain/release contract. Borrowed services and keys are used only inside their array's lifetime.
use super::Plist;
use crate::error::{Error, Result};
use core_foundation::{
    array::{CFArray, CFArrayGetCount, CFArrayGetValueAtIndex, CFArrayRef},
    base::{CFGetTypeID, CFRelease, CFType, TCFType},
    data::CFData,
    dictionary::{CFDictionary, CFDictionaryGetTypeID},
    propertylist::{create_data, create_with_data, kCFPropertyListBinaryFormat_v1_0},
    string::{CFString, CFStringRef},
};
use std::{collections::HashMap, ffi::c_void, ptr};
use system_configuration_sys::{dynamic_store::*, network_configuration::*, preferences::*};

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCError() -> i32;
    static kSCNetworkProtocolTypeDNS: CFStringRef;
}
struct Owned<T>(*const T);
impl<T> Owned<T> {
    // Only pass owned references returned by a Create/Copy function.
    unsafe fn new(p: *const T) -> Option<Self> {
        (!p.is_null()).then(|| Self(p))
    }
}
impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        unsafe { CFRelease(self.0.cast()) }
    }
}
fn text(p: CFStringRef) -> Option<String> {
    (!p.is_null()).then(|| unsafe { CFString::wrap_under_get_rule(p) }.to_string())
}
fn service_id(s: SCNetworkServiceRef) -> Option<String> {
    text(unsafe { SCNetworkServiceGetServiceID(s) })
}
fn device(s: SCNetworkServiceRef) -> Option<String> {
    let iface = unsafe { SCNetworkServiceGetInterface(s) };
    if iface.is_null() {
        None
    } else {
        text(unsafe { SCNetworkInterfaceGetBSDName(iface) })
    }
}
fn prefs() -> Option<Owned<__SCPreferences>> {
    unsafe {
        Owned::new(SCPreferencesCreate(
            ptr::null(),
            CFString::new("nesh").as_concrete_TypeRef(),
            ptr::null(),
        ))
    }
}
fn services(
    p: SCPreferencesRef,
) -> std::result::Result<Owned<core_foundation::array::__CFArray>, i32> {
    let current = unsafe { Owned::new(SCNetworkSetCopyCurrent(p)) }.ok_or(libc::ENOENT)?;
    unsafe { Owned::new(SCNetworkSetCopyServices(current.0)) }.ok_or(libc::EIO)
}
fn elements(array: CFArrayRef) -> impl Iterator<Item = *const c_void> {
    (0..unsafe { CFArrayGetCount(array) }).map(move |i| unsafe { CFArrayGetValueAtIndex(array, i) })
}
fn protocol(s: SCNetworkServiceRef) -> Option<Owned<__SCNetworkProtocol>> {
    unsafe { Owned::new(SCNetworkServiceCopyProtocol(s, kSCNetworkProtocolTypeDNS)) }
}
fn plist(raw: *const c_void) -> Result<Option<Plist>> {
    if raw.is_null() {
        return Ok(None);
    }
    let data =
        create_data(raw, kCFPropertyListBinaryFormat_v1_0).map_err(|_| failure(libc::EIO))?;
    if data.bytes().len() > 8 * 1024 * 1024 {
        return Err(failure(libc::EOVERFLOW));
    }
    Plist::from_reader(std::io::Cursor::new(data.bytes()))
        .map(Some)
        .map_err(|e| Error::invalid(e.to_string()))
}
fn row(
    view: &str,
    id: Option<&str>,
    name: Option<&str>,
    raw: *const c_void,
) -> CFDictionary<CFString, CFType> {
    let mut fields = vec![(CFString::new("view"), CFString::new(view).as_CFType())];
    for (key, value) in [("service", id), ("device", name)] {
        if let Some(value) = value {
            fields.push((CFString::new(key), CFString::new(value).as_CFType()));
        }
    }
    if !raw.is_null() {
        fields.push((CFString::new("config"), unsafe {
            CFType::wrap_under_get_rule(raw)
        }));
    }
    CFDictionary::from_CFType_pairs(&fields)
}
fn failure(code: i32) -> Error {
    Error::io(
        "SystemConfiguration",
        std::io::Error::from_raw_os_error(code),
    )
}
pub(super) fn entries() -> Result<Vec<Plist>> {
    let p = prefs().ok_or_else(|| failure(libc::EIO))?;
    let services = services(p.0).map_err(failure)?;
    let store = unsafe {
        Owned::new(SCDynamicStoreCreate(
            ptr::null(),
            CFString::new("nesh").as_concrete_TypeRef(),
            None,
            ptr::null_mut(),
        ))
    }
    .ok_or_else(|| failure(libc::EIO))?;
    let mut rows = vec![];
    let mut devices = HashMap::new();
    for service in elements(services.0).map(|p| p.cast()) {
        let id = service_id(service).ok_or_else(|| Error::invalid("Missing service ID"))?;
        let name = device(service);
        let proto = protocol(service);
        let raw = proto.as_ref().map_or(ptr::null(), |p| {
            unsafe { SCNetworkProtocolGetConfiguration(p.0) }.cast()
        });
        rows.push(row("configured", Some(&id), name.as_deref(), raw));
        if let Some(name) = name {
            devices.insert(id, name);
        }
    }
    let pattern = CFString::new("State:/Network/(Global|Service/[^/]+)/DNS");
    let keys = unsafe {
        Owned::new(SCDynamicStoreCopyKeyList(
            store.0,
            pattern.as_concrete_TypeRef(),
        ))
    }
    .ok_or_else(|| failure(libc::EIO))?;
    for key in elements(keys.0) {
        let raw = unsafe { Owned::new(SCDynamicStoreCopyValue(store.0, key.cast())) };
        if let Some(raw) = raw
            && unsafe { CFGetTypeID(raw.0) == CFDictionaryGetTypeID() }
        {
            let key = text(key.cast()).ok_or_else(|| Error::invalid("Missing DNS key"))?;
            let id = key
                .strip_prefix("State:/Network/Service/")
                .and_then(|k| k.strip_suffix("/DNS"));
            rows.push(row(
                "active",
                id,
                id.and_then(|k| devices.get(k)).map(String::as_str),
                raw.0,
            ));
        }
    }
    let array = CFArray::from_CFTypes(&rows);
    plist(array.as_CFTypeRef())?
        .and_then(Plist::into_array)
        .ok_or_else(|| failure(libc::EIO))
}
pub(super) struct Failure {
    pub errno: i32,
    pub status: i32,
    pub rollback: i32,
}
impl Failure {
    fn plain(errno: i32) -> Self {
        Self {
            errno,
            status: 0,
            rollback: 0,
        }
    }
    fn last() -> Self {
        let status = unsafe { SCError() };
        Self {
            errno: match status {
                1003 => libc::EACCES,
                1004 => libc::ENOENT,
                3002 | 3005 => libc::EBUSY,
                _ => libc::EIO,
            },
            status,
            rollback: 0,
        }
    }
}
struct Lock(SCPreferencesRef);
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe {
            SCPreferencesUnlock(self.0);
        }
    }
}
fn encode(value: &Plist) -> std::result::Result<Owned<c_void>, Failure> {
    let mut bytes = Vec::new();
    value
        .to_writer_binary(&mut bytes)
        .map_err(|_| Failure::plain(libc::EINVAL))?;
    let (raw, _) = create_with_data(CFData::from_buffer(&bytes), 0)
        .map_err(|_| Failure::plain(libc::EINVAL))?;
    unsafe { Owned::new(raw) }.ok_or_else(|| Failure::plain(libc::EIO))
}
pub(super) fn apply(
    id: &str,
    expected_device: Option<&str>,
    before: Option<&Plist>,
    after: &Plist,
) -> std::result::Result<(), Failure> {
    transaction(id, expected_device, before, after, |p| unsafe {
        SCPreferencesApplyChanges(p) != 0
    })
}
fn transaction(
    id: &str,
    expected_device: Option<&str>,
    before: Option<&Plist>,
    after: &Plist,
    mut apply: impl FnMut(SCPreferencesRef) -> bool,
) -> std::result::Result<(), Failure> {
    let next = encode(after)?;
    let expected = before.map(encode).transpose()?;
    let p = prefs().ok_or_else(Failure::last)?;
    if unsafe { SCPreferencesLock(p.0, 0) } == 0 {
        return Err(Failure::last());
    }
    let _lock = Lock(p.0);
    unsafe {
        SCPreferencesSynchronize(p.0);
    }
    let all = services(p.0).map_err(|_| Failure::last())?;
    let s = elements(all.0)
        .map(|p| p.cast())
        .find(|&s| service_id(s).as_deref() == Some(id))
        .ok_or_else(|| Failure::plain(libc::EBUSY))?;
    if device(s).as_deref() != expected_device {
        return Err(Failure::plain(libc::EBUSY));
    }
    let proto = protocol(s);
    let old: *const c_void = proto.as_ref().map_or(ptr::null(), |p| {
        unsafe { SCNetworkProtocolGetConfiguration(p.0) }.cast()
    });
    let expected = expected.as_ref().map_or(ptr::null(), |p| p.0);
    if old.is_null() != expected.is_null()
        || (!old.is_null() && unsafe { core_foundation::base::CFEqual(old, expected) } == 0)
    {
        return Err(Failure::plain(libc::EBUSY));
    }
    let added = proto.is_none();
    let proto = match proto {
        Some(p) => p,
        None => {
            if unsafe { SCNetworkServiceAddProtocolType(s, kSCNetworkProtocolTypeDNS) } == 0 {
                return Err(Failure::last());
            }
            protocol(s).ok_or_else(Failure::last)?
        }
    };
    if unsafe { SCNetworkProtocolSetConfiguration(proto.0, next.0.cast()) } == 0
        || unsafe { SCPreferencesCommitChanges(p.0) } == 0
    {
        return Err(Failure::last());
    }
    if !apply(p.0) {
        let mut e = Failure::last();
        let restored = unsafe {
            if added {
                SCNetworkServiceRemoveProtocolType(s, kSCNetworkProtocolTypeDNS)
            } else {
                SCNetworkProtocolSetConfiguration(proto.0, expected.cast())
            }
        };
        e.rollback =
            if restored != 0 && unsafe { SCPreferencesCommitChanges(p.0) } != 0 && apply(p.0) {
                1
            } else {
                2
            };
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the disposable service provisioned by macos-dns.sh"]
    fn service_apply_compensation() {
        let id = std::env::var("NESH_TEST_SERVICE_ID").unwrap();
        let name = std::env::var("NESH_TEST_SERVICE_NAME").unwrap();
        let dev = std::env::var("NESH_TEST_SERVICE_DEVICE").unwrap();
        assert!(name.starts_with("nesh-dns-") && unsafe { libc::getuid() } == 0);
        let mut model = [0u8; 128];
        let mut n = model.len();
        assert_eq!(
            unsafe {
                libc::sysctlbyname(
                    c"hw.model".as_ptr(),
                    model.as_mut_ptr().cast(),
                    &mut n,
                    ptr::null_mut(),
                    0,
                )
            },
            0
        );
        assert!(model.starts_with(b"VirtualMac"));
        let read = || {
            let prefs = prefs().unwrap();
            let s = unsafe {
                Owned::new(SCNetworkServiceCopy(
                    prefs.0,
                    CFString::new(&id).as_concrete_TypeRef(),
                ))
            }
            .unwrap();
            assert_eq!(
                text(unsafe { SCNetworkServiceGetName(s.0) }).as_deref(),
                Some(name.as_str())
            );
            assert_eq!(device(s.0).as_deref(), Some(dev.as_str()));
            let proto = protocol(s.0).unwrap();
            plist(unsafe { SCNetworkProtocolGetConfiguration(proto.0) }.cast())
                .unwrap()
                .unwrap()
        };
        let before = read();
        let mut after = before.clone();
        after.as_dictionary_mut().unwrap().insert(
            "SearchDomains".into(),
            Plist::Array(vec!["rollback.nesh.test".into()]),
        );
        assert_ne!(before, after);
        for scenario in 0..=2 {
            let mut calls = 0;
            let result = transaction(
                &id,
                Some(&dev),
                Some(if scenario == 0 { &after } else { &before }),
                &after,
                |p| {
                    calls += 1;
                    calls > scenario && unsafe { SCPreferencesApplyChanges(p) } != 0
                },
            );
            let error = result.err().unwrap();
            assert_eq!(error.rollback, scenario);
            if scenario == 0 {
                assert_eq!(error.errno, libc::EBUSY);
                assert_eq!(calls, 0);
            } else {
                assert_eq!(calls, 2);
            }
            assert_eq!(read(), before);
        }
    }
}
