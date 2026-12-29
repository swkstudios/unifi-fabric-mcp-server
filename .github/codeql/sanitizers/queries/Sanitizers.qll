/**
 * Sanitizer models for the reviewed logging, storage, process-keyed MAC and console-identity
 * boundaries.
 */
private import python
private import semmle.python.ApiGraphs
private import semmle.python.dataflow.new.DataFlow
private import semmle.python.security.dataflow.CleartextLoggingCustomizations
private import semmle.python.security.dataflow.CleartextStorageCustomizations
private import semmle.python.security.dataflow.WeakSensitiveDataHashingCustomizations

// API graphs model external libraries; local imports need their actual variable binding.
// Bind a single Alias, so another member of the same import cannot become a sanitizer.
private predicate importedCall(DataFlow::CallCfgNode call, string moduleName, string member) {
  exists(Alias binding, Name function |
    binding.getValue().(ImportMember).getModule().(ImportExpr).getImportedModuleName() = moduleName and
    binding.getValue().(ImportMember).getName() = member and
    function = call.getFunction().asExpr() and
    function.getVariable() = binding.getAsname().(Name).getVariable() and
    not exists(Assign assign | assign.getATarget().(Name).getVariable() = function.getVariable()) and
    not exists(AugAssign assign | assign.getTarget().(Name).getVariable() = function.getVariable())
  )
}

// A variable name is not evidence of its contents. Require a single producer assignment.
private predicate assignedOnce(DataFlow::Node value, Expr initializer) {
  exists(Assign assignment, Name target |
    target = assignment.getATarget() and
    target.getVariable() = value.asExpr().(Name).getVariable() and
    not target.getVariable().isParameter() and
    assignment.getValue() = initializer and
    not exists(Assign other | other != assignment and
      other.getATarget().(Name).getVariable() = target.getVariable()) and
    not exists(AugAssign other | other.getTarget().(Name).getVariable() = target.getVariable())
  )
}

private predicate selfMethod(DataFlow::CallCfgNode call, Function method, string member) {
  call.getScope() = method and
  call.getFunction().asExpr().(Attribute).getName() = member and
  call.getFunction().asExpr().(Attribute).getObject().(Name).getVariable() =
    method.getArg(0).(Name).getVariable()
}

// The audit helper is trusted only at the reviewed call in AuditStream._record,
// with its unique collection assignment from the configured-secret accessor.
// No barrier is placed on the scrub(text, secrets) inside the generic helper itself.
private predicate auditReason(DataFlow::Node node) {
  exists(DataFlow::CallCfgNode call, DataFlow::CallCfgNode collection,
    Function method, Function accessor, FunctionDef helper |
    node = call and method = call.getScope() and
    call.getLocation().getFile().getRelativePath() = "src/unifi_fabric/audit.py" and
    method.getQualifiedName() = "AuditStream._record" and
    helper.getDefinedFunction().getName() = "_safe_reason" and
    helper.getScope() instanceof Module and
    helper.getLocation().getFile() = call.getLocation().getFile() and
    assignedOnce(call.getFunction(), helper.getValue()) and
    helper.getDefinedFunction().getPositionalParameterCount() = 2 and
    exists(DataFlow::CallCfgNode inner |
      inner.getScope() = helper.getDefinedFunction() and
      importedCall(inner, "unifi_fabric.secret_scrub", "scrub")
    ) and
    forall(DataFlow::CallCfgNode inner |
      inner.getScope() = helper.getDefinedFunction() and
      importedCall(inner, "unifi_fabric.secret_scrub", "scrub") |
      inner.getArg(0).asExpr().(Name).getVariable() =
        helper.getDefinedFunction().getArgByName("text").getVariable() and
      inner.getArg(1).asExpr().(Name).getVariable() =
        helper.getDefinedFunction().getArgByName("secrets").getVariable()
    ) and
    not exists(Assign assignment |
      assignment.getATarget().(Name).getVariable() =
        helper.getDefinedFunction().getArgByName("secrets").getVariable()
    ) and
    not exists(AugAssign assignment |
      assignment.getTarget().(Name).getVariable() =
        helper.getDefinedFunction().getArgByName("secrets").getVariable()
    ) and
    call.getArg(0).asExpr().(Name).getId() = "detail" and
    assignedOnce(call.getArg(1), collection.asExpr()) and
    selfMethod(collection, method, "_secrets") and
    accessor.getQualifiedName() = "AuditStream._secrets" and
    accessor.getScope() = method.getScope() and
    exists(Return ret | ret.getScope() = accessor) and
    forall(Return ret | ret.getScope() = accessor |
      exists(DataFlow::CallCfgNode configured |
        ret.getValue() = configured.asExpr() and
        importedCall(configured, "unifi_fabric.secret_scrub", "configured_secrets") and
        not exists(configured.getArgByName("include_call")) and
        configured.getArgByName("extra").asExpr().(Attribute).getName() = "secrets" and
        configured.getArgByName("extra").asExpr().(Attribute).getObject().(Name).getVariable() =
          accessor.getArg(0).(Name).getVariable()
      )
    )
  )
}

private predicate scrubbed(DataFlow::Node node) {
  exists(DataFlow::CallCfgNode call, DataFlow::CallCfgNode configured, Function method |
    node = call and method = call.getScope() and
    importedCall(call, "unifi_fabric.secret_scrub", "scrub") and
    importedCall(configured, "unifi_fabric.secret_scrub", "configured_secrets") and
    not exists(configured.getArgByName("include_call")) and
    (
      call.getLocation().getFile().getRelativePath() = "src/unifi_fabric/client.py" and
      method.getQualifiedName() = "UniFiClient._audit_write" and
      call.getArg(0).asExpr().(Name).getVariable() = method.getArgByName("upstream_error").getVariable() and
      assignedOnce(call.getArg(1), configured.asExpr()) and
      configured.getArg(0).asExpr().(Attribute).getName() = "_settings" and
      configured.getArg(0).asExpr().(Attribute).getObject().(Name).getVariable() =
        method.getArg(0).(Name).getVariable()
      or
      call.getLocation().getFile().getRelativePath() = "src/unifi_fabric/families/connector/connector.py" and
      method.getQualifiedName() = "_audit_mutation" and
      call.getArg(0).asExpr().(Name).getVariable() = method.getArgByName("path").getVariable() and
      call.getArg(1) = configured and
      exists(DataFlow::CallCfgNode route |
        configured.getArgByName("extra") = route and
        importedCall(route, "unifi_fabric.route_secrets", "request_path_secrets") and
        route.getArg(0).asExpr().(Name).getVariable() = method.getArgByName("method").getVariable() and
        route.getArg(1).asExpr().(Name).getVariable() = method.getArgByName("path").getVariable()
      )
    )
  )
  or auditReason(node)
}

private predicate masked(DataFlow::Node node) {
  exists(DataFlow::CallCfgNode call |
    importedCall(call, "unifi_fabric.redaction", "mask_error_text") and
    node = call and exists(DataFlow::Node clean | scrubbed(clean) | DataFlow::localFlow(clean, call.getArg(0)))
  )
  or
  exists(DataFlow::CallCfgNode call |
    importedCall(call, "unifi_fabric.audit_vocabulary", "mask_path") and
    call.getArgByName("relay").asExpr() instanceof True and node = call and
    exists(DataFlow::Node clean | scrubbed(clean) | DataFlow::localFlow(clean, call.getArg(0)))
  )
}

private predicate keyedMaterial(DataFlow::Node node) {
  exists(DataFlow::CallCfgNode call |
    call = API::moduleImport("hmac").getMember("digest").getACall() and
    call.getLocation().getFile().getRelativePath() = "src/unifi_fabric/fingerprint.py" and
    call.getScope().(Function).getName() = "key_digest_bytes" and
    call.getArg(0).asExpr().(Name).getId() = "_KEY" and
    node = call.getArg(1) and
    exists(Assign key, DataFlow::CallCfgNode random |
      key.getLocation().getFile() = call.getLocation().getFile() and
      key.getATarget().(Name).getId() = "_KEY" and
      random = API::moduleImport("secrets").getMember("token_bytes").getACall() and
      key.getValue() = random.asExpr() and
      random.getArg(0).asExpr().(IntegerLiteral).getValue() = 32 and
      not exists(Assign other | other != key and other.getLocation().getFile() = key.getLocation().getFile() and
        other.getATarget().(Name).getId() = "_KEY")
    )
  )
}

private predicate keyedDigest(DataFlow::Node node) {
  importedCall(node.(DataFlow::CallCfgNode), "unifi_fabric.fingerprint",
    ["key_digest_bytes", "key_digest", "key_fingerprint"])
}

// The Stage L mutation journal files each record under SHA-256 of its console id. The id is
// the connector route's console segment, normalized by pacing.normalize_console_id, an
// identifier and not a credential. The key must be the same in every process, so the digest
// stays unsalted and unkeyed. The barrier is the normalizer's result at that one hash input:
// the callee is the unique unquote/strip/upper function in pacing.py, the call is the
// argument of `hashlib.sha256(<result>.encode())` inside the module-level
// `_mutation_console_identity(console)` of _stagel.py, and its argument is that parameter.
// Any other normalizer call, hash input, function or file keeps the stock finding.
private predicate consoleIdentity(DataFlow::Node node) {
  exists(DataFlow::CallCfgNode normalized, DataFlow::CallCfgNode encoded,
    DataFlow::CallCfgNode digest, Function method, Alias binding, Name pacing |
    node = normalized and
    method = normalized.getScope() and
    normalized.getLocation().getFile().getRelativePath() = "tools/harness/_stagel.py" and
    method.getName() = "_mutation_console_identity" and
    method.getScope() instanceof Module and
    method.getPositionalParameterCount() = 1 and
    // `from unifi_fabric import pacing` is the single binding of the module alias used for the call.
    binding.getValue().(ImportMember).getImportedModuleName() = "unifi_fabric.pacing" and
    pacing = normalized.getFunction().asExpr().(Attribute).getObject() and
    normalized.getFunction().asExpr().(Attribute).getName() = "normalize_console_id" and
    pacing.getVariable() = binding.getAsname().(Name).getVariable() and
    not exists(Assign assign | assign.getATarget().(Name).getVariable() = pacing.getVariable()) and
    not exists(AugAssign assign | assign.getTarget().(Name).getVariable() = pacing.getVariable()) and
    normalized.getArg(0).asExpr().(Name).getVariable() = method.getArgByName("console").getVariable() and
    not exists(normalized.getArg(1)) and
    // The reviewed callee only decodes, trims and upper-cases its argument.
    exists(Function callee |
      callee.getLocation().getFile().getRelativePath() = "src/unifi_fabric/pacing.py" and
      callee.getName() = "normalize_console_id" and
      callee.getScope() instanceof Module and
      callee.getPositionalParameterCount() = 1 and
      count(Function other |
        other.getLocation().getFile() = callee.getLocation().getFile() and
        other.getName() = "normalize_console_id"
      ) = 1 and
      forall(Call inner | inner.getScope() = callee |
        inner.getFunc().(Name).getId() = ["unquote", "range"] or
        inner.getFunc().(Attribute).getName() = ["strip", "upper"]
      )
    ) and
    // The only consumer is `hashlib.sha256(<result>.encode())` in the same function.
    encoded.getFunction().asExpr().(Attribute).getName() = "encode" and
    encoded.getFunction().asExpr().(Attribute).getObject() = normalized.asExpr() and
    not exists(encoded.getArg(0)) and
    digest = API::moduleImport("hashlib").getMember("sha256").getACall() and
    digest.getScope() = method and
    digest.getArg(0) = encoded and
    not exists(digest.getArg(1))
  )
}

class LoggingSanitizer extends CleartextLogging::Sanitizer {
  LoggingSanitizer() { scrubbed(this) or masked(this) or keyedDigest(this) }
}

class StorageSanitizer extends CleartextStorage::Sanitizer {
  StorageSanitizer() { scrubbed(this) or masked(this) or keyedDigest(this) }
}

class NormalHashSanitizer extends NormalHashFunction::Sanitizer {
  NormalHashSanitizer() { keyedMaterial(this) }
}

// SHA-256 is not a weak algorithm for the normal-hash query, so only the password-hashing
// query reports the console identity; the barrier is placed there and nowhere else.
class ExpensiveHashSanitizer extends ComputationallyExpensiveHashFunction::Sanitizer {
  ExpensiveHashSanitizer() { keyedMaterial(this) or consoleIdentity(this) }
}
