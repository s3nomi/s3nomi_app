#[cfg(test)]
mod unit {
    use alloc::{format, vec};
    use std::io::BufReader;
    use std::prelude::v1::*;

    use crate::{
        certs, crls, csr, ec_private_keys, pkcs8_private_keys, private_key, public_keys, read_all,
        rsa_private_keys, Error, Item,
    };

    #[test]
    fn skips_leading_junk() {
        assert_eq!(
            check_both(
                b"junk\n\
                    -----BEGIN RSA PRIVATE KEY-----\n\
                    qw\n\
                    -----END RSA PRIVATE KEY-----\n"
            ),
            vec![Item::Pkcs1Key(vec![0xab].into())]
        );
    }

    #[test]
    fn skips_trailing_junk() {
        assert_eq!(
            check_both(
                b"-----BEGIN RSA PRIVATE KEY-----\n\
                    qw\n\
                    -----END RSA PRIVATE KEY-----\n\
                    junk"
            ),
            vec![Item::Pkcs1Key(vec![0xab].into())]
        );
    }

    #[test]
    fn skips_non_utf8_junk() {
        assert_eq!(
            check_both(
                b"\x00\x00\n\
                    -----BEGIN RSA PRIVATE KEY-----\n\
                    qw\n\
                    -----END RSA PRIVATE KEY-----\n
                    \x00\x00"
            ),
            vec![Item::Pkcs1Key(vec![0xab].into())]
        );
    }

    #[test]
    fn rejects_invalid_base64() {
        let input = b"-----BEGIN RSA PRIVATE KEY-----\n\
                            q=w\n\
                            -----END RSA PRIVATE KEY-----\n";
        assert_eq!(
            format!("{:?}", check_io(input)),
            "Err(Custom { kind: InvalidData, error: \"InvalidTrailingPadding\" })"
        );
        assert!(matches!(check_slice(input), Err(Error::Base64Decode(_))));
    }

    #[test]
    fn rejects_unclosed_start_section() {
        let input = b"-----BEGIN RSA PRIVATE KEY-----\n\
                            qw\n";
        assert_eq!(
            format!("{:?}",
                    check_io(input)),
            "Err(Custom { kind: InvalidData, error: \"section end \\\"RSA PRIVATE KEY\\\" missing\" })"
        );
        assert_eq!(
            check_slice(input),
            Err(Error::MissingSectionEnd {
                end_marker: b"RSA PRIVATE KEY".to_vec()
            })
        )
    }

    #[test]
    fn rejects_bad_start() {
        let input = b"-----BEGIN RSA PRIVATE KEY----\n\
                            qw\n\
                            -----END RSA PRIVATE KEY-----\n";
        assert_eq!(
            format!("{:?}",
                    check_io(input)),
            "Err(Custom { kind: InvalidData, error: \"illegal section start: \\\"-----BEGIN RSA PRIVATE KEY----\\\\n\\\"\" })"
        );
        assert_eq!(
            check_slice(input),
            Err(Error::IllegalSectionStart {
                line: b"-----BEGIN RSA PRIVATE KEY----".to_vec()
            })
        )
    }

    #[test]
    fn skips_unrecognised_section() {
        assert_eq!(
            check_both(
                b"junk\n\
                    -----BEGIN BREAKFAST CLUB-----\n\
                    qw\n\
                    -----END BREAKFAST CLUB-----\n"
            ),
            vec![]
        );
    }

    #[test]
    fn test_pemfile_sections_and_iterators() {
        let pem_bundle = b"\
-----BEGIN CERTIFICATE-----
AQIDBA==
-----END CERTIFICATE-----
-----BEGIN RSA PRIVATE KEY-----
BQYHCA==
-----END RSA PRIVATE KEY-----
-----BEGIN PRIVATE KEY-----
CQoLDA==
-----END PRIVATE KEY-----
-----BEGIN EC PRIVATE KEY-----
DQ4PEA==
-----END EC PRIVATE KEY-----
-----BEGIN PUBLIC KEY-----
ERITFA==
-----END PUBLIC KEY-----
-----BEGIN X509 CRL-----
FRYXGA==
-----END X509 CRL-----
-----BEGIN CERTIFICATE REQUEST-----
GRobHA==
-----END CERTIFICATE REQUEST-----
";

        let parsed_certs: Vec<_> = certs(&mut BufReader::new(&pem_bundle[..]))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(parsed_certs.len(), 1);
        assert_eq!(parsed_certs[0].as_ref(), &[1, 2, 3, 4]);

        let first_key = private_key(&mut BufReader::new(&pem_bundle[..]))
            .unwrap()
            .unwrap();
        assert_eq!(first_key.secret_der(), &[5, 6, 7, 8]);

        let rsa_keys: Vec<_> = rsa_private_keys(&mut BufReader::new(&pem_bundle[..]))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(rsa_keys.len(), 1);
        assert_eq!(rsa_keys[0].secret_pkcs1_der(), &[5, 6, 7, 8]);

        let pkcs8_keys: Vec<_> = pkcs8_private_keys(&mut BufReader::new(&pem_bundle[..]))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(pkcs8_keys.len(), 1);
        assert_eq!(pkcs8_keys[0].secret_pkcs8_der(), &[9, 10, 11, 12]);

        let ec_keys: Vec<_> = ec_private_keys(&mut BufReader::new(&pem_bundle[..]))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(ec_keys.len(), 1);
        assert_eq!(ec_keys[0].secret_sec1_der(), &[13, 14, 15, 16]);

        let pub_keys: Vec<_> = public_keys(&mut BufReader::new(&pem_bundle[..]))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(pub_keys.len(), 1);
        assert_eq!(pub_keys[0].as_ref(), &[17, 18, 19, 20]);

        let parsed_crls: Vec<_> = crls(&mut BufReader::new(&pem_bundle[..]))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(parsed_crls.len(), 1);
        assert_eq!(parsed_crls[0].as_ref(), &[21, 22, 23, 24]);

        let parsed_csr = csr(&mut BufReader::new(&pem_bundle[..]))
            .unwrap()
            .unwrap();
        assert_eq!(parsed_csr.as_ref(), &[25, 26, 27, 28]);

        let all_items: Vec<_> = read_all(&mut BufReader::new(&pem_bundle[..]))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(all_items.len(), 7);
    }

    fn check_both(data: &[u8]) -> Vec<Item> {
        let mut reader = BufReader::new(data);
        let io_outcome = read_all(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let slice_outcome = check_slice(data).unwrap();

        assert_eq!(io_outcome, slice_outcome);

        io_outcome
    }

    fn check_slice(mut data: &[u8]) -> Result<Vec<Item>, Error> {
        let mut items = vec![];
        while let Some((item, rest)) = crate::read_one_from_slice(data)? {
            items.push(item);
            data = rest;
        }

        Ok(items)
    }

    fn check_io(data: &[u8]) -> Result<Vec<Item>, std::io::Error> {
        let mut reader = BufReader::new(data);
        read_all(&mut reader).collect()
    }
}
