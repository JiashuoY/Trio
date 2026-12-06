//! An OpenAPI 3.1 document of an endpoint list.
//!
//! The parts that belong to the application are its options in [`OpenApi`], each
//! required: the operation IDs, the groups, extension fields, which endpoints anyone may
//! call, the descriptions of a success and a refusal, and how a session is presented.
//! Trio describes its own error envelope as the `Error` schema.

use std::collections::BTreeSet;

use schemars::{SchemaGenerator, generate::SchemaSettings};
use serde_json::{Map, Value, json};
use trio_i18n::Catalog;

use super::{Body, Endpoint, problems};

/// The name of the schema of Trio's error envelope.
pub const ERROR_SCHEMA: &str = "Error";

/// The name of the response every refusal points to.
pub const REFUSED_RESPONSE: &str = "Refused";

/// A schema generator for JSON Schema draft 2020-12, keeping definitions where an
/// OpenAPI document keeps them, under `/components/schemas`.
#[must_use]
pub fn generator() -> SchemaGenerator {
    SchemaSettings::draft2020_12()
        .with(|settings| settings.definitions_path = "/components/schemas".into())
        .into_generator()
}

/// A short label for a schema: the component name of a `$ref`, a `const`'s value, the
/// values of an `enum` joined by `" | "`, the labels of `anyOf` or `oneOf` joined the
/// same way, `T[]` for an array of `T`, the types of a type list such as
/// `"string | null"`, and `"any"` for anything else.
#[must_use]
pub fn schema_label(schema: &Value) -> String {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        return reference.rsplit('/').next().unwrap_or(reference).to_owned();
    }
    if let Some(value) = schema.get("const") {
        return value.to_string();
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return joined(values.iter().map(Value::to_string));
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(schemas) = schema.get(key).and_then(Value::as_array) {
            return joined(schemas.iter().map(schema_label));
        }
    }
    match schema.get("type") {
        Some(Value::String(kind)) if kind == "array" => {
            let items = schema
                .get("items")
                .map_or_else(|| "any".to_owned(), schema_label);
            format!("{items}[]")
        }
        Some(Value::String(kind)) => kind.clone(),
        Some(Value::Array(kinds)) => joined(kinds.iter().map(|kind| {
            kind.as_str()
                .map_or_else(|| kind.to_string(), str::to_owned)
        })),
        _ => "any".to_owned(),
    }
}

fn joined(labels: impl Iterator<Item = String>) -> String {
    labels.collect::<Vec<_>>().join(" | ")
}

/// The schemas of every request and response shape of `endpoints`, by component name.
#[must_use]
pub fn component_schemas<A: Copy + 'static>(endpoints: &[Endpoint<A>]) -> Map<String, Value> {
    let mut generator = generator();
    for endpoint in endpoints {
        for shape in endpoint.request.iter().chain(&endpoint.response) {
            shape.schema(&mut generator);
        }
    }
    generator.take_definitions(true)
}

/// The application's choices for its OpenAPI document. Every one is required.
pub struct OpenApi<A: Copy + 'static> {
    /// The document's `info` object: at least its `title` and `version`.
    pub info: Value,
    /// Each endpoint's `operationId`, unique and not empty.
    pub operation_id: fn(&Endpoint<A>) -> &'static str,
    /// The one tag that groups each endpoint.
    pub group: fn(&Endpoint<A>) -> &'static str,
    /// Fields each operation carries beside the standard ones, each named `x-...`.
    pub extensions: fn(&Endpoint<A>) -> Map<String, Value>,
    /// Whether anyone may call an endpoint, without a session.
    pub public: fn(&Endpoint<A>) -> bool,
    /// The description of every successful answer.
    pub success_description: &'static str,
    /// The description of every refusal.
    pub refused_description: &'static str,
    /// How a caller presents its session, or none for a document without security.
    pub session: Option<SecurityScheme>,
}

/// A security scheme of the document.
#[derive(Clone, Debug)]
pub struct SecurityScheme {
    /// The scheme's name under `components.securitySchemes`.
    pub name: &'static str,
    /// The OpenAPI security scheme object, such as
    /// `{"type": "apiKey", "in": "cookie", "name": "..."}`.
    pub scheme: Value,
}

/// The OpenAPI 3.1 document of `endpoints`, with each summary the base-language text of
/// its key in `catalog`, or the key itself when the catalog lacks it.
///
/// Each operation answers `2XX` with its response shape and `4XX` with the `Refused`
/// response, whose body is Trio's error envelope, the `Error` schema. Path parameters
/// are required strings, in the order of the path. A JSON request carries its shape, or
/// any object without one; a request of bytes carries any media type. An endpoint
/// anyone may call carries `"security": []`.
///
/// # Errors
///
/// Every problem [`problems`] finds, an operation ID that is empty or given twice, an
/// extension field not named `x-...`, and a shape named `Error`.
pub fn document<A: Copy + 'static>(
    endpoints: &[Endpoint<A>],
    catalog: &Catalog,
    options: &OpenApi<A>,
) -> Result<Value, String> {
    let mut errors = problems(endpoints);
    let mut generator = generator();
    let mut operation_ids = BTreeSet::new();
    let mut paths = Map::new();
    for endpoint in endpoints {
        let operation_id = (options.operation_id)(endpoint);
        let name = format!("{} {}", endpoint.method, endpoint.path);
        if operation_id.is_empty() {
            errors.push(format!("{name}: empty operation ID"));
        } else if !operation_ids.insert(operation_id) {
            errors.push(format!("{name}: operation ID {operation_id:?} given twice"));
        }
        let mut operation = Map::new();
        operation.insert("operationId".into(), json!(operation_id));
        let summary = catalog
            .text(catalog.base_language(), endpoint.summary)
            .unwrap_or(endpoint.summary);
        operation.insert("summary".into(), json!(summary));
        operation.insert("tags".into(), json!([(options.group)(endpoint)]));
        for (field, value) in (options.extensions)(endpoint) {
            if !field.starts_with("x-") {
                errors.push(format!(
                    "{name}: extension field {field:?} is not named x-..."
                ));
            }
            operation.insert(field, value);
        }
        let parameters: Vec<Value> = endpoint
            .parameters()
            .map(|parameter| {
                json!({"name": parameter, "in": "path", "required": true,
                       "schema": {"type": "string"}})
            })
            .collect();
        if !parameters.is_empty() {
            operation.insert("parameters".into(), Value::Array(parameters));
        }
        let request = match endpoint.body {
            Body::None => None,
            Body::Json => {
                let schema = endpoint.request.map_or_else(
                    || json!({"type": "object"}),
                    |shape| shape.schema(&mut generator),
                );
                Some(json!({"application/json": {"schema": schema}}))
            }
            Body::Bytes => Some(json!({"*/*": {"schema": {"type": "string", "format": "binary"}}})),
        };
        if let Some(content) = request {
            operation.insert(
                "requestBody".into(),
                json!({"required": true, "content": content}),
            );
        }
        let mut success = Map::new();
        success.insert("description".into(), json!(options.success_description));
        if let Some(shape) = endpoint.response {
            let schema = shape.schema(&mut generator);
            success.insert(
                "content".into(),
                json!({"application/json": {"schema": schema}}),
            );
        }
        operation.insert(
            "responses".into(),
            json!({
                "2XX": success,
                "4XX": {"$ref": format!("#/components/responses/{REFUSED_RESPONSE}")},
            }),
        );
        if (options.public)(endpoint) {
            operation.insert("security".into(), json!([]));
        }
        let methods = paths
            .entry(endpoint.path)
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(methods) = methods {
            methods.insert(
                endpoint.method.as_str().to_ascii_lowercase(),
                Value::Object(operation),
            );
        }
    }
    let mut schemas = generator.take_definitions(true);
    if schemas.contains_key(ERROR_SCHEMA) {
        errors.push(format!(
            "a shape is named {ERROR_SCHEMA:?}, the name of Trio's error envelope"
        ));
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    schemas.insert(ERROR_SCHEMA.into(), error_schema());
    let mut components = Map::new();
    components.insert("schemas".into(), Value::Object(schemas));
    components.insert(
        "responses".into(),
        json!({REFUSED_RESPONSE: {
            "description": options.refused_description,
            "content": {"application/json": {
                "schema": {"$ref": format!("#/components/schemas/{ERROR_SCHEMA}")},
            }},
        }}),
    );
    let mut document = Map::new();
    document.insert("openapi".into(), json!("3.1.0"));
    document.insert("info".into(), options.info.clone());
    document.insert("paths".into(), Value::Object(paths));
    if let Some(session) = &options.session {
        components.insert(
            "securitySchemes".into(),
            json!({session.name: session.scheme}),
        );
        document.insert("security".into(), json!([{session.name: []}]));
    }
    document.insert("components".into(), Value::Object(components));
    Ok(Value::Object(document))
}

/// The schema of Trio's error envelope.
fn error_schema() -> Value {
    json!({
        "description": "An error: a stable code, a message key, the message in the \
                        service's base language, and the parameters it was rendered with.",
        "type": "object",
        "required": ["error"],
        "properties": {"error": {
            "type": "object",
            "required": ["code", "key", "message"],
            "properties": {
                "code": {"type": "string"},
                "key": {"type": "string"},
                "message": {"type": "string"},
                "parameters": {"type": "object"},
            },
        }},
        "examples": [{"error": {
            "code": "greeting_taken",
            "key": "greetings.taken",
            "message": "Ada is greeted already.",
            "parameters": {"name": "Ada"},
        }}],
    })
}
