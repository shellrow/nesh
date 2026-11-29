use crate::error::{Error, Result};
use core_foundation::{
    array::{CFArray, CFArrayGetCount, CFArrayRef},
    base::{CFRelease, TCFType},
    string::CFString,
};
use std::{
    ffi::c_void,
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
    },
};
use system_configuration_sys::dynamic_store::*;

type Context = Mutex<Option<(SyncSender<u8>, Arc<AtomicBool>)>>;
unsafe extern "C" fn retain(p: *const c_void) -> *const c_void {
    unsafe { Arc::increment_strong_count(p.cast::<Context>()) };
    p
}
unsafe extern "C" fn release(p: *const c_void) {
    unsafe { Arc::decrement_strong_count(p.cast::<Context>()) };
}
unsafe extern "C" fn changed(_: SCDynamicStoreRef, keys: CFArrayRef, p: *mut c_void) {
    let context = unsafe { &*p.cast::<Context>() }
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some((tx, lost)) = context.as_ref() else {
        return;
    };
    if keys.is_null()
        || unsafe { CFArrayGetCount(keys) } == 0
        || tx.try_send(super::DNS_HINT).is_err()
    {
        lost.store(true, Ordering::Release);
    }
}
unsafe extern "C" {
    fn dispatch_queue_create(name: *const libc::c_char, attr: *const c_void) -> *mut c_void;
    fn dispatch_release(queue: *mut c_void);
    fn dispatch_sync_f(
        queue: *mut c_void,
        context: *mut c_void,
        work: unsafe extern "C" fn(*mut c_void),
    );
}
pub(super) struct DnsWatch {
    context: Arc<Context>,
    store: SCDynamicStoreRef,
    queue: *mut c_void,
}
impl DnsWatch {
    pub(super) fn start(tx: SyncSender<u8>, lost: Arc<AtomicBool>) -> Result<Self> {
        let err = || {
            Error::io(
                "SCDynamicStore DNS notifications",
                std::io::Error::from_raw_os_error(libc::EIO),
            )
        };
        let context = Arc::new(Mutex::new(Some((tx, lost))));
        let mut sc = SCDynamicStoreContext {
            version: 0,
            info: Arc::as_ptr(&context).cast_mut().cast(),
            retain: Some(retain),
            release: Some(release),
            copyDescription: None,
        };
        let store = unsafe {
            SCDynamicStoreCreate(
                ptr::null(),
                CFString::new("nesh monitor").as_concrete_TypeRef(),
                Some(changed),
                &mut sc,
            )
        };
        if store.is_null() {
            return Err(err());
        }
        let queue =
            unsafe { dispatch_queue_create(c"nesh.dns.notifications".as_ptr(), ptr::null()) };
        if queue.is_null() {
            unsafe { CFRelease(store.cast()) };
            return Err(err());
        }
        let watch = Self {
            context,
            store,
            queue,
        };
        let patterns = CFArray::from_CFTypes(
            &[
                "(Setup|State):/Network/(Global|Service/[^/]+)/DNS",
                "Setup:/Network/Service/[^/]+/Interface",
                "Setup:/",
            ]
            .map(CFString::new),
        );
        if unsafe {
            SCDynamicStoreSetNotificationKeys(store, ptr::null(), patterns.as_concrete_TypeRef())
        } == 0
            || unsafe { SCDynamicStoreSetDispatchQueue(store, queue) } == 0
        {
            return Err(err());
        }
        Ok(watch)
    }
}
impl Drop for DnsWatch {
    fn drop(&mut self) {
        unsafe extern "C" fn drained(_: *mut c_void) {}
        // The store retains the Arc for any queued callbacks, even if detaching fails.
        self.context
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        unsafe {
            SCDynamicStoreSetDispatchQueue(self.store, ptr::null_mut());
            dispatch_sync_f(self.queue, ptr::null_mut(), drained);
            CFRelease(self.store.cast());
            dispatch_release(self.queue);
        }
    }
}
