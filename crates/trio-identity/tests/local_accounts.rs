//! Sign-in with local accounts through the real flow, on the embedded adapter, composed
//! with App::start: the sign-in form, the password check, and the administrators' API.

use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    http::{Method, StatusCode, request::Parts},
    routing::get,
};
use serde_json::{Value, json};
use trio_audit::{Audit, AuditPolicy, detail_bytes, widest_text};
use trio_core::{
    Actor, ActorKind, App, Delegator, Module, Role, Status,
    testing::{Call, Reply},
};
use trio_embedded::{Embedded, EmbeddedPolicy};
use trio_identity::{
    AccountInput, Identity, LocalAccountConfig, LocalAccountPolicy, SessionPolicy, SignIn,
    SignInConfig,
};

const PUBLIC_URL: &str = "http://trio.test";
const ACCOUNTS: &str = "/api/v1/trio/identity/accounts";
const ME: &str = "/api/v1/trio/identity/me";

const GREETINGS: Module = Module {
    id: "greetings",
    name: "Greetings",
    summary: "Says hello.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/greetings"),
};

struct Trio {
    app: Router,
    identity: Identity,
    store: Embedded,
}

/// Identity with local accounts and the made-up test policies.
async fn trio() -> Trio {
    trio_with(AuditPolicy::for_tests()).await
}

/// Identity with local accounts, the made-up test policies, and `audit`.
async fn trio_with(audit: AuditPolicy) -> Trio {
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let audit = Audit::new(store.store(), Arc::new(store.clone()), audit).unwrap();
    trio_on(store, audit).await
}

/// Opens a delegated session for whoever asks, as a module starting a program would.
async fn delegate(request: Parts) -> Json<Value> {
    let token = match request.extensions.get::<Delegator>() {
        Some(delegator) => delegator.0.open(&request).await.unwrap(),
        None => None,
    };
    Json(json!({ "token": token }))
}

/// Identity with local accounts and the made-up test policies on `store`, recording in
/// `audit`.
async fn trio_on(store: Embedded, audit: Audit) -> Trio {
    let identity = Identity::new(
        store.store(),
        Arc::new(store.clone()),
        audit.clone(),
        SessionPolicy::for_tests(),
        SignIn::local_for_tests(),
        SignInConfig::LocalAccounts(LocalAccountConfig {
            public_url: PUBLIC_URL.to_owned(),
        }),
    )
    .unwrap();
    let app = App::new()
        .module(
            GREETINGS,
            Router::new()
                .route("/", get(|| async { "hello" }))
                .route("/delegate", get(delegate)),
        )
        .component(identity.clone())
        .component(audit)
        .start(&store.store())
        .await
        .unwrap();
    Trio {
        app,
        identity,
        store,
    }
}

fn input(person_id: &str, password: &str, administrator: bool) -> AccountInput {
    AccountInput {
        person_id: person_id.to_owned(),
        name: format!("{person_id} the tester"),
        email: Some(format!("{person_id}@trio.test")),
        password: password.to_owned(),
        administrator,
    }
}

fn command_line() -> Actor {
    Actor {
        id: "trio".to_owned(),
        kind: ActorKind::Person,
        name: "Trio command line".to_owned(),
        role: Role::Administrator,
        groups: Vec::new(),
    }
}

impl Trio {
    /// Creates an account as the command line would.
    async fn account(&self, person_id: &str, password: &str, administrator: bool) {
        self.identity
            .create_account(
                &command_line(),
                None,
                input(person_id, password, administrator),
            )
            .await
            .unwrap();
    }

    async fn sign_in(&self, person_id: &str, password: &str) -> Reply {
        Call::new(Method::POST, "/auth/sign-in")
            .form(&[
                ("person_id", person_id),
                ("password", password),
                ("return_to", "/api/v1/greetings"),
            ])
            .send(&self.app)
            .await
    }

    /// Signs in and returns the session cookie.
    async fn session(&self, person_id: &str, password: &str) -> String {
        let reply = self.sign_in(person_id, password).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{}", reply.body);
        assert_eq!(reply.location(), "/api/v1/greetings");
        let set = reply.set_cookie("trio_session").unwrap();
        assert!(set.contains("HttpOnly"), "{set}");
        reply.cookie("trio_session").unwrap()
    }

    async fn call(&self, session: &str, method: Method, path: &str, body: Option<Value>) -> Reply {
        let call = Call::new(method, path).header("cookie", &format!("trio_session={session}"));
        let call = match body {
            Some(body) => call.json(body),
            None => call,
        };
        call.send(&self.app).await
    }

    fn actions(&self) -> Vec<String> {
        self.store
            .events()
            .into_iter()
            .map(|(_, event)| event["action"].as_str().unwrap().to_owned())
            .collect()
    }
}

#[tokio::test]
async fn people_sign_in_with_their_password() {
    let trio = trio().await;
    trio.account("ada", "first password", true).await;
    // The form returns where it was asked to, escaped.
    let form = Call::get("/auth/sign-in?return_to=/api/v1/greetings%3Fa%3D%22b%22")
        .send(&trio.app)
        .await;
    assert_eq!(form.status, StatusCode::OK);
    let page = form.body.as_str().unwrap();
    assert!(
        page.contains("<form method=\"post\" action=\"/auth/sign-in\">"),
        "{page}"
    );
    assert!(
        page.contains("value=\"/api/v1/greetings?a=&quot;b&quot;\""),
        "{page}"
    );
    assert_eq!(form.headers["cache-control"], "no-store");
    let outside = Call::get("/auth/sign-in?return_to=https://evil.test/")
        .send(&trio.app)
        .await;
    assert_eq!(outside.code(), "invalid_return_to");

    // A wrong password, an unknown person, and a malformed person ID are refused alike.
    for (person_id, password) in [
        ("ada", "second password"),
        ("bob", "first password"),
        ("not a person", "first password"),
        ("ada", &"x".repeat(500)),
    ] {
        let refused = trio.sign_in(person_id, password).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{person_id}");
        assert_eq!(refused.code(), "sign_in_refused");
        assert!(refused.set_cookie("trio_session").is_none());
    }
    let session = trio.session("ada", "first password").await;
    let me = trio.call(&session, Method::GET, ME, None).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["id"], "ada");
    assert_eq!(me.body["name"], "ada the tester");
    assert_eq!(me.body["role"], "administrator");
    assert_eq!(me.body["email"], "ada@trio.test");
    let hello = trio
        .call(&session, Method::GET, "/api/v1/greetings", None)
        .await;
    assert_eq!(hello.status, StatusCode::OK);
    assert_eq!(
        trio.actions(),
        ["identity.create_account", "identity.sign_in"]
    );
    // Only the hash is kept.
    let kept = trio.store.records("trio_identity.accounts");
    let hash = kept[0].1["password_hash"].as_str().unwrap();
    assert!(hash.starts_with("$argon2id$"), "{hash}");
    assert!(!hash.contains("first password"));

    // Signing out ends the session here; there is no provider to send the browser to.
    let out = trio
        .call(&session, Method::POST, "/auth/sign-out", None)
        .await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert_eq!(out.location(), "/auth/signed-out");
    let gone = trio.call(&session, Method::GET, ME, None).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn administrators_keep_the_accounts() {
    let trio = trio().await;
    trio.account("ada", "first password", true).await;
    let admin = trio.session("ada", "first password").await;
    let created = trio
        .call(
            &admin,
            Method::POST,
            ACCOUNTS,
            Some(json!({
                "person_id": "bob",
                "name": "Bob",
                "password": "bob's password",
                "administrator": false,
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["enabled"], true);
    assert_eq!(created.body["created_by"], "ada");
    assert!(created.body.get("password_hash").is_none());
    let member = trio.session("bob", "bob's password").await;
    let me = trio.call(&member, Method::GET, ME, None).await;
    assert_eq!(me.body["role"], "member");

    // Members may not read or change the accounts.
    for (method, path, body) in [
        (Method::GET, ACCOUNTS.to_owned(), None),
        (
            Method::POST,
            ACCOUNTS.to_owned(),
            Some(
                json!({"person_id": "eve", "name": "Eve", "password": "eve's password", "administrator": true}),
            ),
        ),
        (
            Method::PUT,
            format!("{ACCOUNTS}/ada/password"),
            Some(json!({"password": "taken over!"})),
        ),
        (
            Method::PUT,
            format!("{ACCOUNTS}/ada/enabled"),
            Some(json!({"enabled": false})),
        ),
    ] {
        let refused = trio.call(&member, method, &path, body).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
    }

    // What an administrator sends is checked.
    let policy = LocalAccountPolicy::for_tests();
    for (body, code) in [
        (
            json!({"person_id": "bob", "name": "Bob", "password": "another one", "administrator": false}),
            "account_exists",
        ),
        (
            json!({"person_id": ".cy", "name": "Cy", "password": "cy's password", "administrator": false}),
            "person_id_invalid",
        ),
        (
            json!({"person_id": "cy", "name": "\u{7}", "password": "cy's password", "administrator": false}),
            "account_name_invalid",
        ),
        (
            json!({"person_id": "cy", "name": "Cy", "email": "nowhere", "password": "cy's password", "administrator": false}),
            "email_invalid",
        ),
        (
            json!({"person_id": "cy", "name": "Cy", "password": "x".repeat(policy.min_password_chars - 1), "administrator": false}),
            "password_length",
        ),
        (
            json!({"person_id": "cy", "name": "Cy", "password": "x".repeat(policy.max_password_chars + 1), "administrator": false}),
            "password_length",
        ),
        (
            json!({"person_id": "cy", "name": "Cy", "password": "cy's password", "administrator": false, "groups": []}),
            "invalid_body",
        ),
    ] {
        let refused = trio.call(&admin, Method::POST, ACCOUNTS, Some(body)).await;
        assert_eq!(refused.code(), code);
    }
    let listed = trio.call(&admin, Method::GET, ACCOUNTS, None).await;
    let ids: Vec<&str> = listed
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|account| account["person_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["ada", "bob"]);

    // A new password ends the account's sessions; the old password no longer works.
    let changed = trio
        .call(
            &admin,
            Method::PUT,
            &format!("{ACCOUNTS}/bob/password"),
            Some(json!({"password": "bob's new password"})),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["changed_by"], "ada");
    assert_eq!(
        trio.call(&member, Method::GET, ME, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        trio.sign_in("bob", "bob's password").await.code(),
        "sign_in_refused"
    );
    let member = trio.session("bob", "bob's new password").await;

    // A disabled account cannot sign in, and its sessions end; enabled again, it can.
    let disabled = trio
        .call(
            &admin,
            Method::PUT,
            &format!("{ACCOUNTS}/bob/enabled"),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(disabled.status, StatusCode::OK);
    assert_eq!(disabled.body["enabled"], false);
    assert_eq!(
        trio.call(&member, Method::GET, ME, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        trio.sign_in("bob", "bob's new password").await.code(),
        "sign_in_refused"
    );
    let enabled = trio
        .call(
            &admin,
            Method::PUT,
            &format!("{ACCOUNTS}/bob/enabled"),
            Some(json!({"enabled": true})),
        )
        .await;
    assert_eq!(enabled.body["enabled"], true);
    trio.session("bob", "bob's new password").await;
    for path in [
        format!("{ACCOUNTS}/nobody/password"),
        format!("{ACCOUNTS}/nobody/enabled"),
    ] {
        let body = if path.ends_with("password") {
            json!({"password": "a long password"})
        } else {
            json!({"enabled": false})
        };
        let missing = trio.call(&admin, Method::PUT, &path, Some(body)).await;
        assert_eq!(missing.code(), "account_not_found", "{path}");
    }
    let events: Vec<(String, Value)> = trio
        .store
        .events()
        .into_iter()
        .map(|(_, event)| {
            (
                event["action"].as_str().unwrap().to_owned(),
                event["detail"].clone(),
            )
        })
        .filter(|(action, _)| action.starts_with("identity.") && action != "identity.sign_in")
        .collect();
    // The member's refused changes are recorded as refusals.
    let refused = trio
        .store
        .events()
        .into_iter()
        .filter(|(_, event)| event["outcome"] == "refused")
        .count();
    assert_eq!(refused, 3);
    assert_eq!(
        events,
        [
            (
                "identity.create_account".to_owned(),
                json!({"name": "ada the tester", "email": "ada@trio.test", "administrator": true})
            ),
            (
                "identity.create_account".to_owned(),
                json!({"name": "Bob", "email": null, "administrator": false})
            ),
            (
                "identity.change_password".to_owned(),
                json!({"revoked_sessions": 1})
            ),
            (
                "identity.enable_account".to_owned(),
                json!({"enabled": false, "revoked_sessions": 1})
            ),
            (
                "identity.enable_account".to_owned(),
                json!({"enabled": true, "revoked_sessions": 0})
            ),
        ]
    );
}

#[tokio::test]
async fn local_accounts_have_no_provider_and_no_service_accounts() {
    let trio = trio().await;
    trio.account("ada", "first password", true).await;
    let admin = trio.session("ada", "first password").await;
    for path in [
        "/auth/callback?code=x&state=y",
        "/api/v1/trio/identity/service-accounts",
    ] {
        let missing = trio.call(&admin, Method::GET, path, None).await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{path}");
    }
    let bearer = Call::get(ME)
        .header("authorization", "Bearer anything")
        .send(&trio.app)
        .await;
    assert_eq!(bearer.code(), "access_token_invalid");
    // A form from another origin is refused before the password is checked.
    let foreign = Call::new(Method::POST, "/auth/sign-in")
        .header("origin", "https://evil.test")
        .form(&[("person_id", "ada"), ("password", "first password")])
        .send(&trio.app)
        .await;
    assert_eq!(foreign.code(), "cross_origin_request");
    // A form missing a field is refused with what the form reader reported.
    let incomplete = Call::new(Method::POST, "/auth/sign-in")
        .form(&[("person_id", "ada")])
        .send(&trio.app)
        .await;
    assert_eq!(incomplete.status, StatusCode::BAD_REQUEST);
    assert_eq!(incomplete.code(), "invalid_form");
    assert_eq!(incomplete.body["error"]["key"], "trio.invalid_form");
    assert_eq!(
        incomplete.body["error"]["parameters"]["detail"],
        "Failed to deserialize form body: missing field `password`"
    );
    assert_eq!(
        incomplete.body["error"]["message"],
        "The form is not valid: Failed to deserialize form body: missing field `password`."
    );
}

#[tokio::test]
async fn the_audit_trail_has_room_for_the_widest_account() {
    // Caps just wide enough for the widest account the policy check makes room for.
    let widest = json!({
        "name": widest_text(200, false),
        "email": widest_text(254, false),
        "administrator": false,
    });
    let audit = AuditPolicy {
        max_detail_bytes: detail_bytes(&widest),
        ..AuditPolicy::for_tests()
    };
    SignIn::local_for_tests().audit_room(&audit).unwrap();
    let narrower = AuditPolicy {
        max_detail_bytes: detail_bytes(&widest) - 1,
        ..audit.clone()
    };
    assert!(SignIn::local_for_tests().audit_room(&narrower).is_err());

    // An account with the longest name and email address, in four-byte characters, is
    // created and recorded.
    let trio = trio_with(audit).await;
    let email: String = std::iter::repeat_n('\u{10FFFF}', 250)
        .chain("@x.y".chars())
        .collect();
    trio.identity
        .create_account(
            &command_line(),
            None,
            AccountInput {
                person_id: "ada".to_owned(),
                name: widest_text(200, false),
                email: Some(email),
                password: "a long password".to_owned(),
                administrator: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(trio.actions(), ["identity.create_account"]);
}

#[tokio::test]
async fn an_account_disabled_while_its_password_is_checked_gets_no_session() {
    let trio = trio().await;
    trio.account("bob", "bob's password", false).await;
    // Hold the one writer, so the change and the sign-in below queue for it in turn.
    let held = trio.store.write().await.unwrap();
    let disabling = tokio::spawn({
        let store = trio.store.clone();
        async move {
            store
                .edit("trio_identity.accounts", "bob", |account| {
                    account["enabled"] = false.into();
                })
                .await;
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The sign-in reads the account while it is still enabled, checks the password,
    // and then waits for the writer behind the change.
    let signing_in = tokio::spawn({
        let app = trio.app.clone();
        async move {
            Call::new(Method::POST, "/auth/sign-in")
                .form(&[("person_id", "bob"), ("password", "bob's password")])
                .send(&app)
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!signing_in.is_finished());
    drop(held);
    disabling.await.unwrap();
    let refused = signing_in.await.unwrap();
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(refused.code(), "sign_in_refused");
    assert!(trio.store.records("trio_identity.sessions").is_empty());
    assert_eq!(trio.actions(), ["identity.create_account"]);
}

#[tokio::test]
async fn a_local_account_s_session_is_delegated_with_the_audit_trail_off() {
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let trio = trio_on(store, Audit::off()).await;
    trio.account("ada", "first password", true).await;
    let session = trio.session("ada", "first password").await;
    let opened = trio
        .call(&session, Method::GET, "/api/v1/greetings/delegate", None)
        .await;
    assert_eq!(opened.status, StatusCode::OK, "{}", opened.body);
    let delegated = opened.body["token"].as_str().unwrap().to_owned();
    assert_ne!(delegated, session);
    let me = trio.call(&delegated, Method::GET, ME, None).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.body);
    assert_eq!(me.body["id"], "ada");
    assert_eq!(me.body["role"], "administrator");
    let own = trio.call(&session, Method::GET, ME, None).await;
    assert_eq!(
        me.body["session_expires_at"],
        own.body["session_expires_at"]
    );
    assert!(trio.actions().is_empty());

    // Signing out with it ends only that session.
    let out = Call::new(Method::POST, "/auth/sign-out")
        .header("cookie", &format!("trio_session={delegated}"))
        .send(&trio.app)
        .await;
    assert_eq!(out.location(), "/auth/signed-out");
    assert_eq!(
        trio.call(&delegated, Method::GET, ME, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        trio.call(&session, Method::GET, ME, None).await.status,
        StatusCode::OK
    );
}
