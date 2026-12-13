//! Synchronous calls to the Apple Security framework with Core Foundation ownership.

use core_foundation::{
    base::{CFType, TCFType},
    boolean::CFBoolean,
    data::CFData,
    dictionary::CFDictionary,
    string::{CFString, CFStringRef},
};
use security_framework_sys::{
    base::{errSecAuthFailed, errSecDuplicateItem, errSecItemNotFound, errSecSuccess},
    item::{
        kSecAttrAccount, kSecAttrService, kSecClass, kSecClassGenericPassword, kSecReturnData,
        kSecValueData,
    },
    keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete},
};
use std::{io, ptr, sync::Arc};
use zeroize::Zeroizing;

#[cfg(target_os = "ios")]
use security_framework_sys::{
    access_control::kSecAttrAccessibleWhenUnlockedThisDeviceOnly, item::kSecAttrSynchronizable,
};

#[cfg(target_os = "macos")]
use core_foundation::array::CFArray;
#[cfg(target_os = "macos")]
use security_framework_sys::{
    item::{kSecMatchSearchList, kSecUseKeychain},
    keychain::SecKeychainCopyDefault,
};

#[cfg(target_os = "ios")]
unsafe extern "C" {
    static kSecAttrAccessible: CFStringRef;
}

type Attributes = CFDictionary<CFString, CFType>;

fn attribute(key: CFStringRef, value: impl TCFType) -> (CFString, CFType) {
    // All keys are nonnull, process-lifetime CFString constants owned by Security.framework.
    (
        unsafe { CFString::wrap_under_get_rule(key) },
        value.into_CFType(),
    )
}

fn query(service: &str, account: &str, extra: &[(CFString, CFType)]) -> Attributes {
    // Security.framework exposes these documented keys as process-lifetime CFStrings.
    let mut entries = unsafe {
        vec![
            attribute(
                kSecClass,
                CFString::wrap_under_get_rule(kSecClassGenericPassword),
            ),
            attribute(kSecAttrService, CFString::from(service)),
            attribute(kSecAttrAccount, CFString::from(account)),
        ]
    };
    #[cfg(target_os = "ios")]
    entries.push(unsafe { attribute(kSecAttrSynchronizable, CFBoolean::from(false)) });
    entries.extend_from_slice(extra);
    CFDictionary::from_CFType_pairs(&entries)
}

pub(super) fn insert(service: &str, account: &str, secret: Zeroizing<Vec<u8>>) -> io::Result<()> {
    // The CFData owns an Arc reference to the wiping buffer until the query is released.
    let data = unsafe { attribute(kSecValueData, CFData::from_arc(Arc::new(secret))) };
    #[cfg(target_os = "macos")]
    let extra = [data, unsafe {
        attribute(kSecUseKeychain, default_keychain()?)
    }];
    #[cfg(target_os = "ios")]
    let extra = unsafe {
        [
            data,
            attribute(
                kSecAttrAccessible,
                CFString::wrap_under_get_rule(kSecAttrAccessibleWhenUnlockedThisDeviceOnly),
            ),
        ]
    };
    let attributes = query(service, account, &extra);
    // The dictionary stays valid for the call. A null result pointer requests status only.
    status(unsafe { SecItemAdd(attributes.as_concrete_TypeRef(), ptr::null_mut()) })
}

pub(super) fn load(service: &str, account: &str) -> io::Result<CFData> {
    let returns_data = unsafe { attribute(kSecReturnData, CFBoolean::from(true)) };
    #[cfg(target_os = "macos")]
    let extra = [returns_data, search_default_keychain()?];
    #[cfg(target_os = "ios")]
    let extra = [returns_data];
    let attributes = query(service, account, &extra);
    let mut result = ptr::null();
    // On success the API transfers ownership of a CF type to the caller.
    status(unsafe { SecItemCopyMatching(attributes.as_concrete_TypeRef(), &mut result) })?;
    if result.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing Keychain data",
        ));
    }
    // The create rule releases the returned reference on either downcast outcome.
    unsafe { CFType::wrap_under_create_rule(result) }
        .downcast_into::<CFData>()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected Keychain result type",
            )
        })
}

pub(super) fn remove(service: &str, account: &str) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    let extra = [search_default_keychain()?];
    #[cfg(target_os = "ios")]
    let extra = [];
    let attributes = query(service, account, &extra);
    // The dictionary stays alive throughout the synchronous call.
    status(unsafe { SecItemDelete(attributes.as_concrete_TypeRef()) })
}

#[cfg(target_os = "macos")]
fn default_keychain() -> io::Result<CFType> {
    let mut keychain = ptr::null_mut();
    // On success the API returns an owned keychain object.
    status(unsafe { SecKeychainCopyDefault(&mut keychain) })?;
    if keychain.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no default Keychain",
        ));
    }
    // SecKeychainRef is a Core Foundation object returned under the copy rule.
    Ok(unsafe { CFType::wrap_under_create_rule(keychain.cast()) })
}

#[cfg(target_os = "macos")]
fn search_default_keychain() -> io::Result<(CFString, CFType)> {
    let keychains = CFArray::from_CFTypes(&[default_keychain()?]);
    Ok(unsafe { attribute(kSecMatchSearchList, keychains) })
}

fn status(code: i32) -> io::Result<()> {
    if code == errSecSuccess {
        return Ok(());
    }
    let kind = if code == errSecItemNotFound {
        io::ErrorKind::NotFound
    } else if code == errSecDuplicateItem {
        io::ErrorKind::AlreadyExists
    } else if code == errSecAuthFailed {
        io::ErrorKind::PermissionDenied
    } else {
        io::ErrorKind::Other
    };
    Err(io::Error::new(
        kind,
        format!("Keychain returned OSStatus {code}"),
    ))
}
