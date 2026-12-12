use base64::{engine::general_purpose::STANDARD, Engine};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use ycall_server::{identity, store::AdminActor, store::Store};

#[tokio::test]
async fn persistent_identity_is_shared_across_servers_but_authority_and_challenges_are_not() {
    let dir = tempfile::tempdir().unwrap();
    let first_path = dir.path().join("first.sqlite3");
    let second_path = dir.path().join("second.sqlite3");
    let first = Store::open(&first_path).unwrap();
    let second = Store::open(&second_path).unwrap();
    let private = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(private.verifying_key().to_encoded_point(false).as_bytes());
    let uid = identity::key(&public).unwrap().0;
    let first_server = first.server_id().await.unwrap();
    let second_server = second.server_id().await.unwrap();
    assert_ne!(first_server, second_server);

    for store in [&first, &second] {
        assert_eq!(
            store
                .authenticate(public.clone(), String::new())
                .await
                .unwrap()
                .uid,
            uid
        );
    }
    first.init_admin(public.clone()).await.unwrap();
    assert!(first.access(uid.clone()).await.unwrap().admin);
    assert!(!second.access(uid.clone()).await.unwrap().admin);
    second
        .ban(AdminActor::Local, uid.clone(), true)
        .await
        .unwrap();
    assert!(second
        .authenticate(public.clone(), String::new())
        .await
        .is_err());
    assert!(first
        .authenticate(public.clone(), String::new())
        .await
        .is_ok());

    // A shared UID identifies the key; it does not make a captured proof portable.
    let audience = "https://first.example";
    let proof: Signature =
        private.sign(identity::challenge(&first_server, "nonce", audience).as_bytes());
    let proof = STANDARD.encode(proof.to_bytes());
    assert_eq!(
        identity::verify(&public, &proof, &first_server, "nonce", audience).unwrap(),
        uid
    );
    assert!(identity::verify(&public, &proof, &second_server, "nonce", audience).is_err());
    drop(first);
    drop(second);
    assert_eq!(
        Store::open(&first_path)
            .unwrap()
            .authenticate(public.clone(), String::new())
            .await
            .unwrap()
            .uid,
        uid
    );
    assert!(Store::open(&second_path)
        .unwrap()
        .authenticate(public, String::new())
        .await
        .is_err());
}
