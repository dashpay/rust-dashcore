use super::super::tests::context;
use super::*;
use crate::descriptor::descriptor_checksum;

const TPRV: &str = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
const TPUB: &str = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
const NOT_ALL: &str =
    "Not all private keys provided. Some wallet functionality may return unexpected errors";

/// The import `importdescriptors` makes of `desc` (its checksum added) with `rest`'s members,
/// and its warnings; the error's code and message otherwise.
fn import(
    desc: &str,
    rest: &str,
    private_keys_enabled: bool,
) -> Result<(DescriptorImport, bool, Vec<String>), (i32, String)> {
    let checksum = descriptor_checksum(desc).unwrap();
    let text = format!(r#"{{"desc":"{desc}#{checksum}"{rest}}}"#);
    let data = UniValue::read(text.as_bytes()).unwrap();
    let mut warnings = Vec::new();
    let ctx = context();
    descriptor_import(&ctx, &data, 77, private_keys_enabled, &mut warnings)
        .map(|(import, untyped)| (import, untyped, warnings))
        .map_err(|e| {
            let object = e.to_object();
            (e.code(), member(&object, "message").unwrap().get_str().unwrap().to_owned())
        })
}

/// Each error in Core's order, with its text.
// Core: wallet/rpc/backup.cpp:1686-1782
#[test]
fn a_descriptor_request_is_refused_as_in_core() {
    let ranged = format!("pkh({TPRV}/*)");
    let fixed = format!("pkh({TPRV}/0)");
    let watch = format!("pkh({TPUB}/*)");
    for (desc, rest, enabled, code, message) in [
        (&*ranged, r#","label":"*""#, true, -11, "Invalid label name"),
        (
            &fixed,
            r#","range":1"#,
            true,
            -8,
            "Range should not be specified for an un-ranged descriptor",
        ),
        (
            &ranged,
            r#","range":[2,1]"#,
            true,
            -8,
            "Range specified as [begin,end] must not have begin after end",
        ),
        (&ranged, r#","range":[1,5],"next_index":6"#, true, -8, "next_index is out of range"),
        (&ranged, r#","range":[1,5],"next_index":0"#, true, -8, "next_index is out of range"),
        (&fixed, r#","active":true"#, true, -8, "Active descriptors must be ranged"),
        (
            &ranged,
            r#","range":1,"label":"x""#,
            true,
            -8,
            "Ranged descriptors should not have a label",
        ),
        (
            &fixed,
            r#","internal":true,"label":"x""#,
            true,
            -8,
            "Internal addresses should not have a label",
        ),
        (
            &format!("combo({TPRV}/*)"),
            r#","active":true,"range":1"#,
            true,
            -4,
            "Combo descriptors cannot be set to active",
        ),
        (
            &fixed,
            "",
            false,
            -4,
            "Cannot import private keys to a wallet with private keys disabled",
        ),
        (
            &format!("pkh({TPUB}/0'/*)"),
            "",
            false,
            -4,
            "Cannot expand descriptor. Probably because of hardened derivations without private keys provided",
        ),
        (
            &watch,
            "",
            true,
            -4,
            "Cannot import descriptor without private keys to a wallet with private keys enabled",
        ),
    ] {
        let got = import(desc, rest, enabled).err();
        assert_eq!(got, Some((code, message.to_owned())), "{rest}");
    }
    let ctx = context();
    let refuse = |text: &str| {
        let data = UniValue::read(text.as_bytes()).unwrap();
        descriptor_import(&ctx, &data, 1, true, &mut Vec::new()).err().unwrap().to_object().write()
    };
    assert_eq!(refuse("{}"), r#"{"code":-8,"message":"Descriptor not found."}"#);
    assert_eq!(refuse(r#"{"desc":"pk()"}"#), r#"{"code":-5,"message":"Missing checksum"}"#);
}

#[test]
fn a_descriptor_request_keeps_cores_range_and_warnings() {
    let ranged = format!("pkh({TPRV}/*)");
    let (got, untyped, warnings) = import(&ranged, r#","active":true"#, true).unwrap();
    assert!(got.active && !got.internal && !untyped);
    assert_eq!((got.range, got.next_index), (Some((0, 1000)), Some(0)));
    assert_eq!((got.timestamp, got.label.as_deref()), (Birth::Time(77), Some("")));
    assert_eq!(warnings, ["Range not given, using default keypool range"]);

    let (got, _, warnings) =
        import(&ranged, r#","range":[3,5],"next_index":5,"internal":true"#, true).unwrap();
    assert!(got.internal && !got.active);
    assert_eq!((got.range, got.next_index), (Some((3, 6)), Some(5)));
    assert!(warnings.is_empty());

    let (got, ..) = import(&format!("pkh({TPRV}/0)"), r#","label":"x""#, true).unwrap();
    assert_eq!((got.range, got.next_index, got.label.as_deref()), (None, None, Some("x")));

    // A bare multisig has no output type, so it does not become active.
    let bare = format!("multi(1,{TPRV}/*,{TPUB}/1/*)");
    let (got, untyped, warnings) = import(&bare, r#","active":true,"range":1"#, true).unwrap();
    assert!(!got.active && untyped);
    assert!(warnings.is_empty(), "the xpub is the xprv's, so its secret is known");

    let other = "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
    let part = format!("sh(multi(1,{TPRV}/*,{other}))");
    let (.., warnings) = import(&part, r#","range":1"#, true).unwrap();
    assert_eq!(warnings, [NOT_ALL]);
}

#[test]
fn an_entry_needs_a_timestamp() {
    let read = |text: &str| {
        import_timestamp(&UniValue::read(text.as_bytes()).unwrap(), 9)
            .map_err(|e| e.to_object().write())
    };
    assert_eq!(read(r#"{"timestamp":5}"#), Ok(5));
    assert_eq!(read(r#"{"timestamp":"now"}"#), Ok(9));
    assert_eq!(
        read(r#"{"timestamp":"then"}"#),
        Err(r#"{"code":-3,"message":"Expected number or \"now\" timestamp value for key. got type string"}"#.into())
    );
    assert_eq!(
        read("[]"),
        Err(r#"{"code":-3,"message":"Missing required timestamp field for key"}"#.into())
    );
}

/// The command puts the descriptor into the error that the service gives without it.
// Core: wallet/rpc/backup.cpp:1796
#[test]
fn a_descriptor_the_wallet_does_not_take_is_named_by_the_command() {
    for (error, code, message) in [
        (
            WalletError::Wallet("Could not add descriptor".into()),
            -4,
            "Could not add descriptor 'pkh(x)#y'",
        ),
        (WalletError::Wallet("something else".into()), -4, "something else"),
    ] {
        let error = with_descriptor(error, "pkh(x)#y");
        let object = error.to_object();
        assert_eq!(error.code(), code);
        assert_eq!(member(&object, "message").unwrap().get_str().unwrap(), message);
    }
}
